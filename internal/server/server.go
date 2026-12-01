// Package server connects one or several UDS ECUs to a CAN bus through
// ISO-TP: each ECU receives physical requests on its own identifier
// (segmented messages allowed) and functional requests on the shared
// functional identifier (single frames only), and sends every response and
// unsolicited message on its response identifier.
package server

import (
	"errors"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/adpego/godocan/internal/can"
	"github.com/adpego/godocan/internal/isotp"
	"github.com/adpego/godocan/internal/uds"
)

// requestQueue bounds the requests waiting for the ECU (e.g. while it
// simulates response pending); further requests are dropped.
const requestQueue = 64

// Config describes the CAN addressing of the ECU.
type Config struct {
	// Physical: Rx is the request address, Tx the response address, plus
	// the ISO-TP parameters.
	Physical isotp.Config
	// Functional request address; nil disables functional addressing.
	Functional *isotp.Address
	// PeriodicID sends periodic data as single frames on this identifier
	// (UUDT); nil sends them as ISO-TP messages on the response address.
	PeriodicID *uint32
}

type request struct {
	data       []byte
	functional bool
}

// Node is an ECU on the bus with its CAN addressing.
type Node struct {
	Name   string // used in the log when there are several ECUs
	Config Config
	ECU    *uds.ECU
}

// Server serves UDS requests received on a CAN bus for one or several ECUs.
// Every ECU processes its requests in its own goroutine, like real ECUs.
type Server struct {
	bus   can.Bus
	nodes []*node
}

type node struct {
	name     string // log prefix
	cfg      Config
	bus      can.Bus
	ecu      *uds.ECU
	phys     *isotp.Link
	fn       *isotp.Link
	requests chan request
}

// New creates a server for a single ECU on bus.
func New(cfg Config, bus can.Bus, ecu *uds.ECU) (*Server, error) {
	return NewMulti(bus, Node{Config: cfg, ECU: ecu})
}

// NewMulti creates a server for several ECUs sharing bus. Their physical
// addresses must differ (see Config); functional requests reach every ECU
// whose Functional address matches.
func NewMulti(bus can.Bus, nodes ...Node) (*Server, error) {
	if len(nodes) == 0 {
		return nil, errors.New("no ECU")
	}
	s := &Server{bus: bus}
	for _, nd := range nodes {
		n := &node{cfg: nd.Config, bus: bus, ecu: nd.ECU, requests: make(chan request, requestQueue)}
		if len(nodes) > 1 {
			n.name = nd.Name + ": "
		}
		var err error
		n.phys, err = isotp.NewLink(n.cfg.Physical, bus, func(m []byte) { n.enqueue(m, false) })
		if err != nil {
			return nil, fmt.Errorf("%s%w", n.name, err)
		}
		if n.cfg.Functional != nil {
			fc := n.cfg.Physical
			fc.Rx = *n.cfg.Functional
			fc.SingleFrameOnly = true // functional requests are single frames (ISO 15765-2)
			if n.fn, err = isotp.NewLink(fc, bus, func(m []byte) { n.enqueue(m, true) }); err != nil {
				return nil, fmt.Errorf("%s%w", n.name, err)
			}
		}
		s.nodes = append(s.nodes, n)
	}
	return s, nil
}

func (n *node) enqueue(data []byte, functional bool) {
	select {
	case n.requests <- request{data: data, functional: functional}:
	default:
		log.Printf("%srequest % X dropped: %d requests already waiting", n.name, data, requestQueue)
	}
}

// Serve reads frames until the bus fails or is closed.
func (s *Server) Serve() error {
	var wg sync.WaitGroup
	for _, n := range s.nodes {
		wg.Go(n.process)
	}
	defer func() {
		for _, n := range s.nodes {
			close(n.requests)
		}
		wg.Wait()
	}()
	for {
		f, err := s.bus.Read()
		if err != nil {
			if errors.Is(err, can.ErrClosed) {
				return nil
			}
			return fmt.Errorf("can read: %w", err)
		}
		for _, n := range s.nodes {
			switch {
			case n.phys.Matches(f):
				n.phys.HandleFrame(f)
			case n.fn != nil && n.fn.Matches(f):
				n.fn.HandleFrame(f)
			}
		}
	}
}

// process hands the requests to the ECU, one at a time, and sends the
// responses.
func (n *node) process() {
	cl := n.client()
	for r := range n.requests {
		kind := "physical"
		if r.functional {
			kind = "functional"
		}
		log.Printf("%sRequest (%s): % X", n.name, kind, r.data)
		for _, m := range n.ecu.Process(cl, r.data, r.functional) {
			time.Sleep(m.Delay)
			if err := n.phys.Send(m.Data); err != nil {
				log.Printf("%sresponse % X: %v", n.name, m.Data, err)
				break
			}
		}
	}
}

func (n *node) client() uds.Client {
	c := client{n: n}
	if n.cfg.PeriodicID != nil {
		return periodicClient{c}
	}
	return c
}

// client sends unsolicited messages (events, periodic data) to the tester.
// CAN has no connection: the client never disconnects.
type client struct{ n *node }

func (c client) Send(data []byte) error { return c.n.phys.Send(data) }
func (c client) Done() <-chan struct{}  { return nil }

// periodicClient sends periodic data as single unsegmented frames (UUDT,
// no PCI) on the periodic identifier. Data too long for one frame is skipped.
type periodicClient struct{ client }

func (c periodicClient) SendPeriodic(data []byte) error {
	link := c.n.phys
	if len(data) > link.MaxFrameData() {
		log.Printf("%speriodic data % X does not fit in a frame: skipped", c.n.name, data)
		return nil
	}
	f := link.Frame(data)
	f.ID = *c.n.cfg.PeriodicID
	return c.n.bus.Write(f)
}
