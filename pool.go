package main

import (
	"container/list"
	"context"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/hashicorp/yamux"
)

type carrier struct {
	session  *yamux.Session
	lifetime context.Context
	active   int // protected by pool.mu
	observed *observedConn
}

// Sample off the stream-opening path, using the existing session handler.
// Yamux keepalive remains responsible for liveness. Ping also returns on shutdown.
func (c *carrier) sampleUntilClosed(interval time.Duration) {
	timer := time.NewTimer(rand.N(interval))
	defer timer.Stop()
	for {
		select {
		case <-c.session.CloseChan():
			return
		case <-timer.C:
			started := time.Now()
			_, err := c.session.Ping()
			if c.session.IsClosed() {
				return
			}
			// Include the time spent waiting for the local writer.
			c.observed.recordProbe(time.Since(started), err)
			timer.Reset(interval)
		}
	}
}

// Bound the latency bias so even a slow path can help with a burst.
// Unknown paths start with a one-stream penalty until their first sample.
func (c *carrier) cost(adaptive bool) int {
	if !adaptive || c.observed == nil {
		return c.active
	}
	rtt := c.observed.rttNS.Load()
	switch {
	case rtt < 0:
		return c.active + 4
	case rtt == 0:
		return c.active + 1
	default:
		return c.active + int(min(4, time.Duration(rtt)/(50*time.Millisecond)))
	}
}

type pool struct {
	mu       sync.Mutex
	carriers []*carrier
	next     int
	adaptive bool
	waiters  list.List
}

type poolWaiter struct {
	limit    int
	element  *list.Element
	ready    chan struct{}
	assigned *carrier // published by closing ready under pool.mu
}

func newPool() *pool { return &pool{} }

func (p *pool) add(c *carrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.carriers = append(p.carriers, c)
	p.dispatch(c)
}

func (p *pool) remove(c *carrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for i, current := range p.carriers {
		if current == c {
			last := len(p.carriers) - 1
			p.carriers[i] = p.carriers[last]
			p.carriers[last] = nil
			p.carriers = p.carriers[:last]
			return
		}
	}
}

func (p *pool) acquire(limit int, skip map[*carrier]bool) (*carrier, *poolWaiter) {
	return p.acquireAvoidingStalls(limit, skip, 0)
}

func (p *pool) acquireAvoidingStalls(limit int, skip map[*carrier]bool, threshold time.Duration) (*carrier, *poolWaiter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	var choice *carrier
	var chosenIndex, bestCost int
	var choiceStalled, sawStalled bool
	var now int64
	if threshold > 0 {
		now = time.Now().UnixNano()
	}
	for i := range p.carriers {
		index := (p.next + i) % len(p.carriers)
		c := p.carriers[index]
		if c.active >= limit || skip[c] || c.session.IsClosed() {
			continue
		}
		stalled := false
		if threshold > 0 && c.observed != nil {
			started := c.observed.writingSince.Load()
			stalled = started != 0 && now-started >= int64(threshold)
		}
		sawStalled = sawStalled || stalled
		cost := c.cost(p.adaptive && !stalled)
		if choice == nil || (choiceStalled && !stalled) || (choiceStalled == stalled && cost < bestCost) {
			choice, chosenIndex, choiceStalled, bestCost = c, index, stalled, cost
			// No lower cost is possible. With stall tracking enabled we
			// still scan the rest for the avoidance counter.
			if cost == 0 && threshold == 0 {
				break
			}
		}
	}
	if choice == nil {
		w := &poolWaiter{limit: limit, ready: make(chan struct{})}
		w.element = p.waiters.PushBack(w)
		return nil, w
	}
	if sawStalled && !choiceStalled && choice.observed != nil {
		choice.observed.owner.stallAvoided.Add(1)
	}
	choice.active++
	p.next = (chosenIndex + 1) % len(p.carriers)
	return choice, nil
}

// Called with mu held. On saturation, only newly available capacity needs
// assignment. Reserve it before waking each waiter to prevent a stampede.
func (p *pool) dispatch(c *carrier) {
	for p.waiters.Len() > 0 {
		w := p.waiters.Front().Value.(*poolWaiter)
		if c.active >= w.limit || c.session.IsClosed() {
			return
		}
		p.waiters.Remove(w.element)
		w.element = nil
		c.active++
		w.assigned = c
		close(w.ready)
	}
}

// Cancellation may race with dispatch. Return an already reserved slot
// directly to the next waiter, or unlink the pending request in O(1).
func (p *pool) abandon(w *poolWaiter) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if w.assigned == nil {
		p.waiters.Remove(w.element)
		return
	}
	w.assigned.active--
	p.dispatch(w.assigned)
}

func (p *pool) release(c *carrier) {
	p.mu.Lock()
	defer p.mu.Unlock()
	c.active--
	p.dispatch(c)
}
