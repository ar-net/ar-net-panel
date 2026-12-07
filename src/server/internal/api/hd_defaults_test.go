package api

import "testing"

func TestSeedHDDefaultsEmptyTenantNoop(t *testing.T) {
	cats, sla, fields, err := seedHDDefaultsForTenant(t.Context(), nil, "")
	if err != nil {
		t.Fatal(err)
	}
	if cats != 0 || sla != 0 || fields != 0 {
		t.Fatalf("expected zeros, got %d %d %d", cats, sla, fields)
	}
}

func TestAgentBelongsRejectsEmptyID(t *testing.T) {
	ok, err := agentBelongsToTicketTenant(t.Context(), nil, "", "11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("empty agent id must not belong")
	}
	ok, err = agentBelongsToTicketTenant(t.Context(), nil, "not-a-uuid", "11111111-1111-1111-1111-111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("invalid uuid must not belong")
	}
}
