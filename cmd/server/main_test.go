package main

import (
	"slices"
	"testing"

	"github.com/adpego/godocan/internal/can"
	"github.com/adpego/godocan/internal/config"
)

// TestExampleConfig makes sure the shipped configurations are always valid.
func TestExampleConfig(t *testing.T) {
	for _, path := range []string{"../../config.yaml", "../../tests/e2e/config.yaml", "../../tests/e2e/multi_ecu.yaml"} {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("%s: load: %v", path, err)
		}
		applyCANDefaults(&cfg.CAN)
		if _, err := buildNodes(cfg); err != nil {
			t.Fatalf("%s: buildNodes: %v", path, err)
		}
	}
}

func parse(t *testing.T, doc string) config.CANConfig {
	t.Helper()
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	applyCANDefaults(&cfg.CAN)
	return cfg.CAN
}

func TestCANDefaults(t *testing.T) {
	c := parse(t, "ecu: {}\n")
	if c.Interface != "can0" || c.RequestID != 0x7E0 || c.ResponseID != 0x7E8 || *c.FunctionalID != 0x7DF {
		t.Errorf("11-bit defaults: %+v", c)
	}
	s, err := buildServerConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	p := s.Physical
	if p.Rx.ID != 0x7E0 || p.Tx.ID != 0x7E8 || p.Rx.ExtAddr != nil || p.FD || s.Functional.ID != 0x7DF || s.PeriodicID != nil {
		t.Errorf("server config: %+v", s)
	}

	c = parse(t, "can:\n  extended_ids: true\n  request_id: 0x18DA10F1\n  response_id: 0x18DAF110\n")
	if *c.FunctionalID != 0x18DB33F1 {
		t.Errorf("29-bit functional default: 0x%X", *c.FunctionalID)
	}
	if s, err := buildServerConfig(c); err != nil || !s.Physical.Rx.Extended || !s.Functional.Extended {
		t.Errorf("29-bit: %+v %v", s, err)
	}
}

func TestExtendedAddressing(t *testing.T) {
	c := parse(t, `
can:
  addressing: extended
  request_id: 0x600
  response_id: 0x601
  functional_id: 0x600
  rx_address: 0x10
  tx_address: 0xF1
  functional_address: 0xFE
`)
	s, err := buildServerConfig(c)
	if err != nil {
		t.Fatal(err)
	}
	if *s.Physical.Rx.ExtAddr != 0x10 || *s.Physical.Tx.ExtAddr != 0xF1 || *s.Functional.ExtAddr != 0xFE {
		t.Errorf("addresses: %+v", s)
	}
}

func TestInvalidCANConfig(t *testing.T) {
	for name, doc := range map[string]string{
		"11-bit id too big":     "can:\n  request_id: 0x800\n  response_id: 0x7E8\n",
		"same ids":              "can:\n  request_id: 0x7E0\n  response_id: 0x7E0\n",
		"functional = response": "can:\n  functional_id: 0x7E8\n",
		"functional = request":  "can:\n  functional_id: 0x7E0\n",
		"unknown addressing":    "can:\n  addressing: mixed\n",
		"periodic id too big":   "can:\n  periodic_response_id: 0x1000\n",
	} {
		if _, err := buildServerConfig(parse(t, doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func parseConfig(t *testing.T, doc string) *config.Config {
	t.Helper()
	cfg, err := config.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	applyCANDefaults(&cfg.CAN)
	return cfg
}

func TestBuildNodes(t *testing.T) {
	nodes, err := buildNodes(parseConfig(t, "ecu: {name: engine}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 1 || nodes[0].Name != "engine" || nodes[0].Config.Physical.Rx.ID != 0x7E0 {
		t.Errorf("single ECU: %+v", nodes)
	}

	nodes, err = buildNodes(parseConfig(t, `
can: {interface: vcan0, padding: 0xCC}
ecus:
  - name: engine
    can: {request_id: 0x7E0, response_id: 0x7E8, periodic_response_id: 0x6E8}
  - name: gearbox
    can: {request_id: 0x7E1, response_id: 0x7E9}
  - can: {request_id: 0x7E2, response_id: 0x7EA}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 3 || nodes[1].Name != "gearbox" || nodes[1].Config.Physical.Rx.ID != 0x7E1 ||
		nodes[1].Config.Physical.Tx.ID != 0x7E9 || *nodes[1].Config.Physical.Padding != 0xCC ||
		*nodes[0].Config.PeriodicID != 0x6E8 || nodes[2].Name != "ecus[2]" {
		t.Errorf("three ECUs: %+v", nodes)
	}
	got := filters(nodes)
	want := []can.Filter{{ID: 0x7E0}, {ID: 0x7DF}, {ID: 0x7E1}, {ID: 0x7E2}}
	if !slices.Equal(got, want) {
		t.Errorf("filters: got %+v, want %+v", got, want)
	}
}

func TestBuildNodesExtendedAddressing(t *testing.T) {
	nodes, err := buildNodes(parseConfig(t, `
can: {addressing: extended, request_id: 0x6F1, functional_id: 0x6F1, functional_address: 0xDF, tx_address: 0xF1}
ecus:
  - can: {rx_address: 0x10, response_id: 0x610}
  - can: {rx_address: 0x12, response_id: 0x612}
`))
	if err != nil {
		t.Fatal(err)
	}
	if len(nodes) != 2 || *nodes[1].Config.Physical.Rx.ExtAddr != 0x12 || nodes[1].Config.Physical.Rx.ID != 0x6F1 {
		t.Errorf("nodes: %+v", nodes)
	}
	if f := filters(nodes); len(f) != 1 || f[0].ID != 0x6F1 {
		t.Errorf("one filter for the shared identifier: %+v", f)
	}
}

func TestBuildNodesConflicts(t *testing.T) {
	for name, doc := range map[string]string{
		"same request id":          "ecus: [{can: {request_id: 0x7E0, response_id: 0x7E8}}, {can: {request_id: 0x7E0, response_id: 0x7E9}}]",
		"same response id":         "ecus: [{can: {request_id: 0x7E0, response_id: 0x7E8}}, {can: {request_id: 0x7E1, response_id: 0x7E8}}]",
		"inherited ids":            "ecus: [{name: a}, {name: b}]",
		"request = other response": "ecus: [{can: {request_id: 0x7E0, response_id: 0x7E8}}, {can: {request_id: 0x7E8, response_id: 0x7E9}}]",
		"periodic = other request": "ecus: [{can: {request_id: 0x7E0, response_id: 0x7E8, periodic_response_id: 0x7E1}}, {can: {request_id: 0x7E1, response_id: 0x7E9}}]",
		"functional used":          "can: {functional_id: 0x7E1}\necus: [{can: {request_id: 0x7E0, response_id: 0x7E8}}, {can: {request_id: 0x7E2, response_id: 0x7E1}}]",
		"same extended address": "can: {addressing: extended, request_id: 0x6F1, functional_id: 0x6F1}\n" +
			"ecus: [{can: {rx_address: 0x10, response_id: 0x610}}, {can: {rx_address: 0x10, response_id: 0x612}}]",
		"invalid ECU":     "ecus: [{name: a, dids: [{id: 1}, {id: 1}]}]",
		"invalid CAN ids": "ecus: [{can: {request_id: 0x800, response_id: 0x7E8}}]",
	} {
		if _, err := buildNodes(parseConfig(t, doc)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
