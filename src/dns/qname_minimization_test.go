package dns

import (
	"testing"

	mdns "github.com/miekg/dns"
)

func TestMinimizedQuestionsProbesAncestorsThenOriginalType(t *testing.T) {
	questions, err := MinimizedQuestions("WWW.Example.COM", mdns.TypeAAAA, mdns.ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	want := []mdns.Question{
		{Name: "com.", Qtype: mdns.TypeNS, Qclass: mdns.ClassINET},
		{Name: "example.com.", Qtype: mdns.TypeNS, Qclass: mdns.ClassINET},
		{Name: "www.example.com.", Qtype: mdns.TypeAAAA, Qclass: mdns.ClassINET},
	}
	if len(questions) != len(want) {
		t.Fatalf("got %v, want %v", questions, want)
	}
	for i := range want {
		if questions[i] != want[i] {
			t.Errorf("question %d = %+v, want %+v", i, questions[i], want[i])
		}
	}
}

func TestMinimizedQuestionsHandlesSingleLabelAndRoot(t *testing.T) {
	single, err := MinimizedQuestions("com.", mdns.TypeNS, mdns.ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(single) != 1 || single[0] != (mdns.Question{Name: "com.", Qtype: mdns.TypeNS, Qclass: mdns.ClassINET}) {
		t.Fatalf("single-label questions = %+v", single)
	}
	root, err := MinimizedQuestions(".", mdns.TypeDNSKEY, mdns.ClassINET)
	if err != nil {
		t.Fatal(err)
	}
	if len(root) != 1 || root[0].Name != "." || root[0].Qtype != mdns.TypeDNSKEY {
		t.Fatalf("root questions = %+v", root)
	}
}

func TestMinimizedQuestionsRejectsInvalidQuestion(t *testing.T) {
	for _, test := range []struct {
		name  string
		qtype uint16
		class uint16
	}{
		{name: "bad..name", qtype: mdns.TypeA, class: mdns.ClassINET},
		{name: "example.com.", qtype: 0, class: mdns.ClassINET},
		{name: "example.com.", qtype: mdns.TypeA, class: mdns.ClassCHAOS},
	} {
		if _, err := MinimizedQuestions(test.name, test.qtype, test.class); err == nil {
			t.Errorf("MinimizedQuestions(%q, %d, %d) succeeded", test.name, test.qtype, test.class)
		}
	}
}
