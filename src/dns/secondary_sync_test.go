package dns

import (
	"context"
	"encoding/base64"
	"net"
	"strconv"
	"testing"

	mdns "github.com/miekg/dns"
)

func TestApplyAXFRBuildsSecondarySOAAndSnapshot(t *testing.T) {
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 1, SerialKnown: true, DefaultTTL: 300}
	soa := secondaryTestSOA("example.test.", 42)
	record := secondaryTestRR(t, "www.example.test. 0 IN A 192.0.2.44")
	snapshot, err := applySecondaryTransfer(zone, nil, []mdns.RR{soa, record, mdns.Copy(soa)})
	if err != nil {
		t.Fatalf("applySecondaryTransfer: %v", err)
	}
	if snapshot.Zone.Serial != 42 || !snapshot.Zone.SerialKnown || snapshot.Zone.MName != "ns1.example.test." || snapshot.Zone.SOATTL != 600 || len(snapshot.Records) != 1 {
		t.Fatalf("snapshot = %#v", snapshot)
	}
	if snapshot.Records[0].String() != record.String() {
		t.Fatalf("snapshot record = %q, want %q", snapshot.Records[0], record)
	}
}

func TestApplyIXFRDeletesAndAddsRecords(t *testing.T) {
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 41, SerialKnown: true}
	oldRecord := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.10")
	newRecord := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.11")
	oldSOA := secondaryTestSOA(zone.Name, 41)
	newSOA := secondaryTestSOA(zone.Name, 42)
	snapshot, err := applySecondaryTransfer(zone, []mdns.RR{oldRecord}, []mdns.RR{
		newSOA, oldSOA, oldRecord, newSOA, newRecord, newSOA,
	})
	if err != nil {
		t.Fatalf("applySecondaryTransfer: %v", err)
	}
	if snapshot.Zone.Serial != 42 || len(snapshot.Records) != 1 || snapshot.Records[0].String() != newRecord.String() {
		t.Fatalf("snapshot = zone serial %d records %#v", snapshot.Zone.Serial, snapshot.Records)
	}
}

func TestApplyIXFRRejectsDiscontinuousSerialChain(t *testing.T) {
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 41, SerialKnown: true}
	oldRecord := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.10")
	newRecord := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.11")
	latest := secondaryTestSOA(zone.Name, 43)
	if _, err := applySecondaryTransfer(zone, []mdns.RR{oldRecord}, []mdns.RR{
		latest, secondaryTestSOA(zone.Name, 41), oldRecord,
		secondaryTestSOA(zone.Name, 42), newRecord,
		secondaryTestSOA(zone.Name, 43),
	}); err == nil {
		t.Fatal("IXFR accepted a chain that ended before the advertised latest serial")
	}
}

func TestApplySecondaryTransferNoChangeAndOutOfZoneRejection(t *testing.T) {
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 42, SerialKnown: true}
	soa := secondaryTestSOA(zone.Name, 42)
	snapshot, err := applySecondaryTransfer(zone, nil, []mdns.RR{soa})
	if err != nil || !snapshot.NoChange || snapshot.Zone.Serial != 42 {
		t.Fatalf("no-change snapshot = %#v, %v", snapshot, err)
	}
	outside := secondaryTestRR(t, "outside.invalid. 180 IN A 192.0.2.44")
	if _, err := applySecondaryTransfer(zone, nil, []mdns.RR{soa, outside, mdns.Copy(soa)}); err == nil {
		t.Fatal("AXFR accepted an out-of-zone record")
	}
}

func TestApplyAXFRRejectsSameSerialDataChangesAndStaleSerials(t *testing.T) {
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 42, SerialKnown: true}
	current := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.10")
	changed := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.11")
	soaSame := secondaryTestSOA(zone.Name, zone.Serial)
	if _, err := applySecondaryTransfer(zone, []mdns.RR{current}, []mdns.RR{soaSame, changed, mdns.Copy(soaSame)}); err == nil {
		t.Fatal("AXFR accepted changed data without a serial increment")
	}
	soaOld := secondaryTestSOA(zone.Name, zone.Serial-1)
	if _, err := applySecondaryTransfer(zone, []mdns.RR{current}, []mdns.RR{soaOld, changed, mdns.Copy(soaOld)}); err == nil {
		t.Fatal("AXFR accepted a stale serial")
	}
}

func TestFetchSecondarySnapshotUsesTSIGAuthenticatedIXFR(t *testing.T) {
	keyName := "secondary-xfr.example.test."
	secret := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	soa := secondaryTestSOA("example.test.", 42)
	record := secondaryTestRR(t, "www.example.test. 180 IN A 192.0.2.44")
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	server := &mdns.Server{
		Listener: listener, Net: "tcp", TsigSecret: map[string]string{keyName: secret},
		Handler: mdns.HandlerFunc(func(writer mdns.ResponseWriter, request *mdns.Msg) {
			if writer.TsigStatus() != nil {
				t.Errorf("master rejected request TSIG: %v", writer.TsigStatus())
				return
			}
			transfer := &mdns.Transfer{}
			envelopes := make(chan *mdns.Envelope, 1)
			envelopes <- &mdns.Envelope{RR: []mdns.RR{soa, record, mdns.Copy(soa)}}
			close(envelopes)
			if err := transfer.Out(writer, request, envelopes); err != nil {
				t.Errorf("write transfer response: %v", err)
			}
		}),
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- server.ActivateAndServe() }()
	t.Cleanup(func() {
		_ = server.Shutdown()
		if err := <-serveErr; err != nil {
			t.Errorf("master server shutdown: %v", err)
		}
	})
	_, port, err := net.SplitHostPort(listener.Addr().String())
	if err != nil {
		t.Fatalf("master address: %v", err)
	}
	if _, err := strconv.Atoi(port); err != nil {
		t.Fatalf("master port: %v", err)
	}
	zone := Zone{Kind: "secondary", Name: "example.test.", Serial: 1, SerialKnown: true, SOATTL: 600}
	snapshot, err := FetchSecondarySnapshot(context.Background(), zone,
		[]string{net.JoinHostPort("127.0.0.1", port)}, nil, keyName, mdns.HmacSHA256, secret)
	if err != nil {
		t.Fatalf("FetchSecondarySnapshot: %v", err)
	}
	if snapshot.Zone.Serial != 42 || !snapshot.Zone.SerialKnown || len(snapshot.Records) != 1 || snapshot.Records[0].String() != record.String() {
		t.Fatalf("snapshot = %#v", snapshot)
	}
}

func secondaryTestSOA(name string, serial uint32) *mdns.SOA {
	return &mdns.SOA{
		Hdr: mdns.RR_Header{Name: name, Rrtype: mdns.TypeSOA, Class: mdns.ClassINET, Ttl: 600},
		Ns:  "ns1.example.test.", Mbox: "hostmaster.example.test.", Serial: serial,
		Refresh: 3600, Retry: 600, Expire: 1209600, Minttl: 60,
	}
}

func secondaryTestRR(t *testing.T, value string) mdns.RR {
	t.Helper()
	record, err := mdns.NewRR(value)
	if err != nil {
		t.Fatalf("NewRR(%q): %v", value, err)
	}
	return record
}
