// guard_linux.go|client/internal/leaseguard/guard_linux.go|rev 2.1.0
//go:build linux && !android

// Package leaseguard bounds the lifetime of the tunnel separately from the
// client process. Its hook only drops traffic, leaving regular ACLs in force.
package leaseguard

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

var errGate = errors.New("kernel lease enforcement unavailable")

// NFT_META_TIME_NS is in the Linux UAPI but is missing from x/sys/unix.
// Linux exposes this 64-bit value in host byte order.
const nftMetaTimeNS expr.MetaKey = 30

type Gate struct {
	name  string
	table string
	lock  net.Listener
}

func Clock() (time.Duration, error) {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_BOOTTIME, &ts); err != nil {
		return 0, err
	}
	return time.Duration(ts.Nano()), nil
}

func New(name string) (*Gate, error) {
	if name == "" || name == "." || name == ".." || len(name) >= unix.IFNAMSIZ || strings.ContainsAny(name, "\x00/ \t\r\n:") {
		return nil, errGate
	}
	table := fmt.Sprintf("netbranch_lease_%x", sha256.Sum256([]byte(name)))[:len("netbranch_lease_")+24]
	// The abstract socket belongs to this network namespace. Process loss
	// releases ownership but leaves the kernel's cutoff in force.
	lock, err := net.Listen("unix", "@"+table)
	if err != nil {
		return nil, errGate
	}
	g := &Gate{name: name, table: table, lock: lock}
	if err := g.replace(time.Time{}, 0); err != nil {
		_ = lock.Close()
		return nil, err
	}
	return g, nil
}

// Suspend holds the interface closed while a new policy is being applied.
// The process retains its namespace lock.
func (g *Gate) Suspend() error {
	if g == nil || g.lock == nil {
		return errGate
	}
	return g.replace(time.Time{}, 0)
}

// Keep a closed gate after shutdown. A new daemon must load a fresh authorized
// map to grant traffic. The table name is a reserved per-interface binding.
func (g *Gate) Close() error {
	if g == nil || g.lock == nil {
		return nil
	}
	err := g.replace(time.Time{}, 0)
	_ = g.lock.Close()
	g.lock = nil
	return err
}

func (g *Gate) Allow(until time.Time, remaining time.Duration) error {
	if g == nil || g.lock == nil {
		return errGate
	}
	// Truncate both deadlines early to allow for kernel clock granularity.
	until = until.Add(-250 * time.Millisecond)
	remaining = min(remaining-250*time.Millisecond, time.Until(until))
	if remaining < time.Millisecond || remaining > time.Hour {
		_ = g.replace(time.Time{}, 0)
		return errGate
	}
	return g.replace(until, remaining)
}

func (g *Gate) replace(until time.Time, remaining time.Duration) error {
	return g.install(until, remaining, nil)
}

func (g *Gate) install(until time.Time, remaining time.Duration, policy *direct) error {
	conn, err := nftables.New()
	if err != nil {
		return err
	}
	tables, err := conn.ListTablesOfFamily(nftables.TableFamilyINet)
	if err != nil {
		return err
	}
	marker := []byte("netbranch-lease/v2/" + g.name)
	for _, t := range tables {
		if t.Name != g.table {
			continue
		}
		// Never replace another component's table merely because the name
		// matched. The marker occupies a separate unhooked chain.
		chain, err := conn.ListChain(t, "guard_owner")
		if err != nil {
			return errGate
		}
		rules, err := conn.GetRules(t, chain)
		if err != nil || len(rules) == 0 || !bytes.Equal(rules[0].UserData, marker) {
			return errGate
		}
		conn.DelTable(t)
	}
	table := conn.CreateTable(&nftables.Table{Name: g.table, Family: nftables.TableFamilyINet})
	owner := conn.AddChain(&nftables.Chain{Name: "guard_owner", Table: table})
	conn.AddRule(&nftables.Rule{Table: table, Chain: owner, UserData: marker, Exprs: []expr.Any{&expr.Verdict{Kind: expr.VerdictReturn}}})
	name := make([]byte, unix.IFNAMSIZ)
	copy(name, g.name)
	active := &nftables.Set{Table: table, Name: "granted", KeyType: nftables.TypeIFName, HasTimeout: true}
	var values []nftables.SetElement
	if remaining > 0 {
		values = []nftables.SetElement{{Key: name, Timeout: remaining}}
	}
	if err := conn.AddSet(active, values); err != nil {
		return err
	}
	if policy != nil {
		if err := policy.build(conn, table); err != nil {
			return err
		}
	}
	for _, h := range []struct {
		name       string
		hook       *nftables.ChainHook
		directions []expr.MetaKey
	}{
		{"guard_input", nftables.ChainHookInput, []expr.MetaKey{expr.MetaKeyIIFNAME}},
		{"guard_output", nftables.ChainHookOutput, []expr.MetaKey{expr.MetaKeyOIFNAME}},
		{"guard_forward", nftables.ChainHookForward, []expr.MetaKey{expr.MetaKeyIIFNAME, expr.MetaKeyOIFNAME}},
	} {
		chain := conn.AddChain(&nftables.Chain{Name: h.name, Table: table, Hooknum: h.hook, Priority: nftables.ChainPriorityRef(-301), Type: nftables.ChainTypeFilter})
		for _, key := range h.directions {
			add := func(checks ...expr.Any) {
				rules := []expr.Any{&expr.Meta{Key: key, Register: 1}, &expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: name}}
				rules = append(rules, checks...)
				rules = append(rules, &expr.Verdict{Kind: expr.VerdictDrop})
				conn.AddRule(&nftables.Rule{Table: table, Chain: chain, Exprs: rules, UserData: marker})
			}
			add(&expr.Lookup{SourceRegister: 1, SetName: active.Name, SetID: active.ID, Invert: true})
			if remaining > 0 {
				// CLOCK_REALTIME includes suspend. The independent set timeout also
				// prevents a rollback of wall time from extending the elapsed budget.
				add(&expr.Meta{Key: nftMetaTimeNS, Register: 1},
					&expr.Byteorder{SourceRegister: 1, DestRegister: 2, Op: expr.ByteorderHton, Len: 8, Size: 8},
					&expr.Cmp{Op: expr.CmpOpGte, Register: 2, Data: binaryutil.BigEndian.PutUint64(uint64(until.UnixNano()))})
			}
			if policy != nil {
				policy.restrict(conn, table, chain, key, name, marker)
			}
		}
	}
	// Deletion and replacement are one atomic batch. If installation fails,
	// yesterday's grant remains capped by its original expiry.
	return conn.Flush()
}
