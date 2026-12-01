package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/adpego/godocan/internal/can"
	"github.com/adpego/godocan/internal/config"
	"github.com/adpego/godocan/internal/isotp"
	"github.com/adpego/godocan/internal/server"
	"github.com/adpego/godocan/internal/uds/services"
)

const (
	defaultInterface      = "can0"
	defaultRequestID      = 0x7E0
	defaultResponseID     = 0x7E8
	defaultFunctionalID   = 0x7DF      // OBD/UDS functional request, 11-bit
	defaultFunctionalID29 = 0x18DB33F1 // ISO 15765-4 functional request, 29-bit
)

func main() {
	configPath := flag.String("config", "config.yaml", "path to the configuration file")
	flag.Parse()

	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("failed to load config: %v", err)
	}
	applyCANDefaults(&cfg.CAN)

	nodes, err := buildNodes(cfg)
	if err != nil {
		log.Fatalf("invalid config: %v", err)
	}

	c := cfg.CAN
	// FD frames are always received; sending them needs fd: true.
	bus, err := can.Open(c.Interface, true, filters(nodes)...)
	if err != nil {
		log.Fatal(err)
	}
	srv, err := server.NewMulti(bus, nodes...)
	if err != nil {
		log.Fatalf("invalid CAN config: %v", err)
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sig
		bus.Close()
	}()

	for _, n := range nodes {
		log.Printf("ECU %q on %s: requests %s, responses %s, functional %s", n.Name, c.Interface,
			n.Config.Physical.Rx, n.Config.Physical.Tx, functionalString(c))
	}
	if err := srv.Serve(); err != nil {
		log.Fatal(err)
	}
}

// buildNodes creates the ECUs of the configuration with their CAN
// addressing, checking that no two ECUs use the same addresses.
func buildNodes(cfg *config.Config) ([]server.Node, error) {
	list, err := cfg.ECUList()
	if err != nil {
		return nil, err
	}
	var nodes []server.Node
	used := map[isotpKey]string{} // address -> "ECU (role)"
	claim := func(a isotp.Address, owner string) error {
		k := keyOf(a)
		if other, ok := used[k]; ok {
			return fmt.Errorf("%s uses %s, already used by %s", owner, a, other)
		}
		used[k] = owner
		return nil
	}
	for i, e := range list {
		name := e.ECU.Name
		if name == "" {
			name = fmt.Sprintf("ecus[%d]", i)
		}
		ecu, err := services.New(e.ECU)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		sc, err := buildServerConfig(e.CAN)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if err := claim(sc.Physical.Rx, name+" (request_id)"); err != nil {
			return nil, err
		}
		if err := claim(sc.Physical.Tx, name+" (response_id)"); err != nil {
			return nil, err
		}
		if sc.PeriodicID != nil {
			if err := claim(isotp.Address{ID: *sc.PeriodicID, Extended: e.CAN.ExtendedIDs}, name+" (periodic_response_id)"); err != nil {
				return nil, err
			}
		}
		nodes = append(nodes, server.Node{Name: name, Config: sc, ECU: ecu})
	}
	// The functional address is shared, but no ECU may use it physically.
	if f := nodes[0].Config.Functional; f != nil {
		if owner, ok := used[keyOf(*f)]; ok {
			return nil, fmt.Errorf("functional address %s is used by %s", *f, owner)
		}
	}
	return nodes, nil
}

// isotpKey identifies an address on the bus. With extended addressing,
// several ECUs share an identifier with different address bytes.
type isotpKey struct {
	id       uint32
	extended bool
	extAddr  int // -1 = normal addressing
}

func keyOf(a isotp.Address) isotpKey {
	k := isotpKey{id: a.ID, extended: a.Extended, extAddr: -1}
	if a.ExtAddr != nil {
		k.extAddr = int(*a.ExtAddr)
	}
	return k
}

// filters returns the receive filters of the bus: every request identifier
// and the functional identifier.
func filters(nodes []server.Node) []can.Filter {
	var out []can.Filter
	seen := map[isotpKey]bool{}
	add := func(a isotp.Address) {
		k := isotpKey{id: a.ID, extended: a.Extended}
		if !seen[k] {
			seen[k] = true
			out = append(out, can.Filter{ID: a.ID, Extended: a.Extended})
		}
	}
	for _, n := range nodes {
		add(n.Config.Physical.Rx)
		if n.Config.Functional != nil {
			add(*n.Config.Functional)
		}
	}
	return out
}

func functionalString(c config.CANConfig) string {
	if c.FunctionalID == nil {
		return "disabled"
	}
	return fmt.Sprintf("0x%X", *c.FunctionalID)
}

// applyCANDefaults fills the settings left out of the configuration.
func applyCANDefaults(c *config.CANConfig) {
	if c.Interface == "" {
		c.Interface = defaultInterface
	}
	if c.RequestID == 0 && c.ResponseID == 0 {
		c.RequestID, c.ResponseID = defaultRequestID, defaultResponseID
	}
	if c.FunctionalID == nil {
		id := uint32(defaultFunctionalID)
		if c.ExtendedIDs {
			id = defaultFunctionalID29
		}
		c.FunctionalID = &id
	}
}

// buildServerConfig validates the CAN configuration and converts it.
func buildServerConfig(c config.CANConfig) (server.Config, error) {
	maxID := uint32(0x7FF)
	if c.ExtendedIDs {
		maxID = 0x1FFFFFFF
	}
	ids := map[string]uint32{"request_id": c.RequestID, "response_id": c.ResponseID}
	if c.FunctionalID != nil {
		ids["functional_id"] = *c.FunctionalID
	}
	if c.PeriodicID != nil {
		ids["periodic_response_id"] = *c.PeriodicID
	}
	for name, id := range ids {
		if id > maxID {
			return server.Config{}, fmt.Errorf("%s 0x%X does not fit in %d bits", name, id, map[bool]int{false: 11, true: 29}[c.ExtendedIDs])
		}
	}
	if c.RequestID == c.ResponseID {
		return server.Config{}, fmt.Errorf("request_id and response_id must differ")
	}
	if c.FunctionalID != nil && (*c.FunctionalID == c.ResponseID || (*c.FunctionalID == c.RequestID && c.Addressing != "extended")) {
		return server.Config{}, fmt.Errorf("functional_id must differ from request_id and response_id")
	}

	rx := isotp.Address{ID: c.RequestID, Extended: c.ExtendedIDs}
	tx := isotp.Address{ID: c.ResponseID, Extended: c.ExtendedIDs}
	var functional *isotp.Address
	if c.FunctionalID != nil {
		functional = &isotp.Address{ID: *c.FunctionalID, Extended: c.ExtendedIDs}
	}
	switch c.Addressing {
	case "", "normal":
	case "extended":
		rxAddr, txAddr := c.RxAddress, c.TxAddress
		rx.ExtAddr, tx.ExtAddr = &rxAddr, &txAddr
		if functional != nil {
			fa := rxAddr
			if c.FunctionalAddress != nil {
				fa = *c.FunctionalAddress
			}
			functional.ExtAddr = &fa
		}
	default:
		return server.Config{}, fmt.Errorf("addressing must be normal or extended, got %q", c.Addressing)
	}

	return server.Config{
		Physical: isotp.Config{
			Tx: tx, Rx: rx,
			FD: c.FD, BRS: c.BitrateSwitch, TxDL: c.TxDataLength, Padding: c.Padding,
			BlockSize: c.BlockSize, STmin: c.STmin, MaxRxSize: c.MaxMessageSize,
			NBs:    time.Duration(c.NBsMs) * time.Millisecond,
			NCr:    time.Duration(c.NCrMs) * time.Millisecond,
			WFTMax: c.WFTMax,
		},
		Functional: functional,
		PeriodicID: c.PeriodicID,
	}, nil
}
