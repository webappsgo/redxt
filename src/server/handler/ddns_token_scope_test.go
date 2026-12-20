package handler

import (
	"net/http"
	"testing"

	"github.com/webappsgo/redxt/src/server/middleware"
	"github.com/webappsgo/redxt/src/user"
)

func TestDDNSHostCredentialIsRestrictedToItsUpdateOperation(t *testing.T) {
	var update, hostList, zoneRead *apiRoute
	routes := apiRoutes()
	for i := range routes {
		route := &routes[i]
		switch route.op.ID {
		case "ddns.update":
			update = route
		case "orgs.ddns.hosts.list":
			hostList = route
		case "orgs.zones.list":
			zoneRead = route
		}
	}
	if update == nil || hostList == nil || zoneRead == nil {
		t.Fatal("expected DDNS update, host list, and zone list operations")
	}
	credential := middleware.AuthInfo{
		TokenScope:      "global",
		TokenOwnerType:  "user",
		TokenCapability: "ddns:update:42",
		Scopes:          []string{string(user.PermRecordsWrite)},
	}
	if !tokenScopeAllows(update.op, credential) || update.op.Method != http.MethodPost {
		t.Fatal("host credential cannot use its dedicated update operation")
	}
	if tokenScopeAllows(hostList.op, credential) || tokenScopeAllows(zoneRead.op, credential) {
		t.Fatal("host credential reached an unrelated organization operation")
	}
	credential.Scopes = nil
	if tokenScopeAllows(update.op, credential) {
		t.Fatal("host credential without records:write standing can update DNS")
	}
}
