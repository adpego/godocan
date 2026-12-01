package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"

	"gopkg.in/yaml.v3"
)

// CANConfig describes the CAN side of the ECU: SocketCAN interface,
// identifiers and ISO 15765-2 (ISO-TP) transport parameters.
type CANConfig struct {
	Interface    string  `yaml:"interface"`     // SocketCAN interface; defaults to can0
	RequestID    uint32  `yaml:"request_id"`    // physical requests (tester -> ECU); defaults to 0x7E0
	ResponseID   uint32  `yaml:"response_id"`   // responses (ECU -> tester); defaults to 0x7E8
	FunctionalID *uint32 `yaml:"functional_id"` // functional requests; defaults to 0x7DF (11-bit) or 0x18DB33F1 (29-bit)
	ExtendedIDs  bool    `yaml:"extended_ids"`  // 29-bit identifiers

	// Addressing: normal (default) or extended, where the first data byte
	// of every frame is an address: rx_address in received physical frames,
	// functional_address in received functional frames, tx_address in sent
	// frames.
	Addressing        string `yaml:"addressing"`
	RxAddress         uint8  `yaml:"rx_address"`
	TxAddress         uint8  `yaml:"tx_address"`
	FunctionalAddress *uint8 `yaml:"functional_address"` // defaults to rx_address

	FD            bool   `yaml:"fd"`             // send CAN FD frames (received FD frames are always accepted)
	BitrateSwitch bool   `yaml:"bitrate_switch"` // CAN FD bit rate switch flag on sent frames
	TxDataLength  int    `yaml:"tx_dl"`          // data bytes per sent frame: 8, or with FD 8-64; defaults to 8 / 64
	Padding       *uint8 `yaml:"padding"`        // pad sent frames to tx_dl with this byte; nil = no padding (FD frames always pad to a valid length, with 0xCC)

	BlockSize      uint8  `yaml:"block_size"`       // BS of the flow control sent to the tester; 0 = no more flow control
	STmin          uint8  `yaml:"st_min"`           // STmin of the flow control sent to the tester (ISO encoding)
	MaxMessageSize uint32 `yaml:"max_message_size"` // largest request accepted (flow control overflow above); defaults to 4095
	NBsMs          int    `yaml:"n_bs_ms"`          // wait for a flow control from the tester; defaults to 1000
	NCrMs          int    `yaml:"n_cr_ms"`          // wait for the next consecutive frame; defaults to 1000
	WFTMax         int    `yaml:"wft_max"`          // flow control WAIT frames accepted in a row; defaults to 10

	// PeriodicID sends ReadDataByPeriodicIdentifier data as single
	// unsegmented frames (UUDT, ISO 15765-3) on this identifier instead of
	// ISO-TP messages on response_id.
	PeriodicID *uint32 `yaml:"periodic_response_id"`
}

type Config struct {
	CAN  CANConfig `yaml:"can"`  // the bus, and the CAN settings of the ECUs
	ECU  ECU       `yaml:"ecu"`  // a single ECU
	ECUs []ECU     `yaml:"ecus"` // several ECUs on the same bus, each with its own can block
}

// BusECU is an ECU with its effective CAN settings.
type BusECU struct {
	ECU ECU
	CAN CANConfig
}

// ECUList returns the ECUs on the bus with their CAN settings: the single
// `ecu` with the top-level can block, or every `ecus` entry with its own can
// block applied on top of the top-level one. The bus settings (interface,
// extended_ids, addressing, functional_id, functional_address) can only be
// set in the top-level block.
func (c *Config) ECUList() ([]BusECU, error) {
	if len(c.ECUs) == 0 {
		if !c.ECU.CAN.IsZero() {
			return nil, errors.New("ecu: set the CAN settings in the top-level can block")
		}
		return []BusECU{{ECU: c.ECU, CAN: c.CAN.clone()}}, nil
	}
	if !reflect.ValueOf(c.ECU).IsZero() {
		return nil, errors.New("use either ecu or ecus, not both")
	}
	out := make([]BusECU, 0, len(c.ECUs))
	for i, e := range c.ECUs {
		can := c.CAN.clone()
		if !e.CAN.IsZero() {
			if err := e.CAN.Decode(&can); err != nil {
				return nil, fmt.Errorf("ecus[%d] (%s): can: %w", i, e.Name, err)
			}
		}
		if !reflect.DeepEqual(can.bus(), c.CAN.bus()) {
			return nil, fmt.Errorf("ecus[%d] (%s): interface, extended_ids, addressing, functional_id and "+
				"functional_address are bus settings: set them in the top-level can block", i, e.Name)
		}
		out = append(out, BusECU{ECU: e, CAN: can})
	}
	return out, nil
}

// clone returns a copy of c that shares no pointers with it.
func (c CANConfig) clone() CANConfig {
	c.FunctionalID = clonePtr(c.FunctionalID)
	c.FunctionalAddress = clonePtr(c.FunctionalAddress)
	c.Padding = clonePtr(c.Padding)
	c.PeriodicID = clonePtr(c.PeriodicID)
	return c
}

func clonePtr[T any](p *T) *T {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// bus returns the settings shared by every ECU on the bus.
func (c CANConfig) bus() CANConfig {
	return CANConfig{
		Interface: c.Interface, ExtendedIDs: c.ExtendedIDs, Addressing: c.Addressing,
		FunctionalID: c.FunctionalID, FunctionalAddress: c.FunctionalAddress,
	}
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	cfg, err := Parse(data)
	if err != nil {
		return nil, err
	}
	// File paths in the configuration are relative to the configuration file.
	dir := filepath.Dir(path)
	cfg.ECU.resolvePaths(dir)
	for i := range cfg.ECUs {
		cfg.ECUs[i].resolvePaths(dir)
	}
	return cfg, nil
}

// resolvePaths makes the file paths of the ECU relative to dir.
func (e *ECU) resolvePaths(dir string) {
	if e.Memory != nil {
		e.Memory.resolvePaths(dir)
	}
	if ft := e.Services.RequestFileTransfer; ft != nil {
		resolve(dir, &ft.Root)
	}
	if a := e.Services.Authentication; a != nil {
		for i := range a.CACertificates {
			resolve(dir, &a.CACertificates[i])
		}
		resolve(dir, &a.ServerCertificate)
		resolve(dir, &a.ServerKey)
	}
}

// Parse decodes a YAML configuration document.
func Parse(data []byte) (*Config, error) {
	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// resolve makes a relative path relative to dir.
func resolve(dir string, p *string) {
	if *p != "" && !filepath.IsAbs(*p) {
		*p = filepath.Join(dir, *p)
	}
}
