//go:build linux

package nftables

import (
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/binaryutil"
	"github.com/google/nftables/expr"
	log "github.com/sirupsen/logrus"
	"golang.org/x/sys/unix"

	"github.com/crowdsecurity/go-cs-lib/slicetools"

	"github.com/crowdsecurity/cs-firewall-bouncer/pkg/cfg"
)

var HookNameToHookID = map[string]nftables.ChainHook{
	"prerouting":  *nftables.ChainHookPrerouting,
	"input":       *nftables.ChainHookInput,
	"forward":     *nftables.ChainHookForward,
	"output":      *nftables.ChainHookOutput,
	"postrouting": *nftables.ChainHookPostrouting,
	"ingress":     *nftables.ChainHookIngress,
}

type nftContext struct {
	chains        map[string]*nftables.Chain
	conn          *nftables.Conn
	sets          map[string]*nftables.Set
	table         *nftables.Table
	tableFamily   nftables.TableFamily
	typeIPAddr    nftables.SetDatatype
	version       string
	payloadOffset uint32
	payloadLength uint32
	priority      int
	blacklists    string
	chainName     string
	tableName     string
	setOnly       bool
}

// convert a binary representation of an IP (4 or 16 bytes) to a string.
func reprIP(ip []byte) string {
	return net.IP(ip).String()
}

func NewNFTV4Context(config *cfg.BouncerConfig) *nftContext {
	if !*config.Nftables.Ipv4.Enabled {
		log.Debug("nftables: ipv4 disabled")

		return &nftContext{}
	}

	log.Debug("nftables: ipv4 enabled")

	ret := &nftContext{
		conn:          &nftables.Conn{},
		version:       "v4",
		tableFamily:   nftables.TableFamilyIPv4,
		typeIPAddr:    nftables.TypeIPAddr,
		payloadOffset: 12,
		payloadLength: 4,
		tableName:     config.Nftables.Ipv4.Table,
		chainName:     config.Nftables.Ipv4.Chain,
		blacklists:    config.BlacklistsIpv4,
		setOnly:       config.Nftables.Ipv4.SetOnly,
		priority:      config.Nftables.Ipv4.Priority,
		sets:          make(map[string]*nftables.Set),
	}

	log.Debugf("nftables: ipv4: %t, table: %s, chain: %s, blacklist: %s, set-only: %t",
		*config.Nftables.Ipv4.Enabled, ret.tableName, ret.chainName, ret.blacklists, ret.setOnly)

	return ret
}

func NewNFTV6Context(config *cfg.BouncerConfig) *nftContext {
	if !*config.Nftables.Ipv6.Enabled {
		log.Debug("nftables: ipv6 disabled")

		return &nftContext{}
	}

	log.Debug("nftables: ipv6 enabled")

	ret := &nftContext{
		conn:          &nftables.Conn{},
		version:       "v6",
		tableFamily:   nftables.TableFamilyIPv6,
		typeIPAddr:    nftables.TypeIP6Addr,
		payloadOffset: 8,
		payloadLength: 16,
		tableName:     config.Nftables.Ipv6.Table,
		chainName:     config.Nftables.Ipv6.Chain,
		blacklists:    config.BlacklistsIpv6,
		setOnly:       config.Nftables.Ipv6.SetOnly,
		priority:      config.Nftables.Ipv6.Priority,
		sets:          make(map[string]*nftables.Set),
	}

	log.Debugf("nftables: ipv6: %t, table6: %s, chain6: %s, blacklist: %s, set-only6: %t",
		*config.Nftables.Ipv6.Enabled, ret.tableName, ret.chainName, ret.blacklists, ret.setOnly)

	return ret
}

// setMembership adds every IP held by one of this context's sets to members, with the set(s) holding it.
func (c *nftContext) setMembership(members map[string][]*nftables.Set) error {
	if c.conn == nil {
		return nil
	}

	for _, set := range c.sets {
		elements, err := c.conn.GetSetElements(set)
		if err != nil {
			return err
		}

		for i := range elements {
			ip := net.IP(elements[i].Key).String()
			members[ip] = append(members[ip], set)
		}
	}

	return nil
}

// elemLifetime is how long the kernel will still enforce one IP, across all sets of a context.
type elemLifetime struct {
	permanent bool          // at least one element carries no timeout
	remaining time.Duration // longest remaining timeout among the timed elements
	// timeouts is the configured timeout of the element in each set holding the IP, by set name.
	// The kernel only re-arms an element whose timeout changes (see refreshTimeout).
	timeouts map[string]time.Duration
}

// setLifetimes records, for every IP held by one of this context's sets, the longest time the
// kernel will still enforce it.
func (c *nftContext) setLifetimes(state map[string]elemLifetime) error {
	if c.conn == nil {
		return nil
	}

	for _, set := range c.sets {
		elements, err := c.conn.GetSetElements(set)
		if err != nil {
			return err
		}

		for i := range elements {
			ip := net.IP(elements[i].Key).String()
			cur := state[ip]

			switch {
			case elements[i].Timeout == 0 && elements[i].Expires == 0:
				cur.permanent = true
			case elements[i].Expires > cur.remaining:
				cur.remaining = elements[i].Expires
			}

			if elements[i].Timeout != 0 {
				if cur.timeouts == nil {
					cur.timeouts = make(map[string]time.Duration)
				}

				cur.timeouts[set.Name] = elements[i].Timeout
			}

			state[ip] = cur
		}
	}

	return nil
}

func (c *nftContext) initSetOnly() error {
	var err error

	// Use existing nftables configuration
	log.Debugf("nftables: ip%s set-only", c.version)

	c.table, err = c.lookupTable()
	if err != nil {
		return err
	}

	set, err := c.conn.GetSetByName(c.table, c.blacklists)
	if err != nil {
		log.Debugf("nftables: could not find ip%s blacklist '%s' in table '%s': creating...", c.version, c.blacklists, c.tableName)

		set = &nftables.Set{
			Name:         c.blacklists,
			Table:        c.table,
			KeyType:      c.typeIPAddr,
			KeyByteOrder: binaryutil.BigEndian,
			HasTimeout:   true,
		}

		if err := c.conn.AddSet(set, []nftables.SetElement{}); err != nil {
			return err
		}

		if err := c.conn.Flush(); err != nil {
			return err
		}
	}

	c.sets[c.blacklists] = set
	log.Debugf("nftables: ip%s set '%s' configured", c.version, c.blacklists)

	return nil
}

func (c *nftContext) initOwnTable(hooks []string) error {
	log.Debugf("nftables: ip%s own table", c.version)

	c.table = c.conn.AddTable(&nftables.Table{
		Family: c.tableFamily,
		Name:   c.tableName,
	})

	for _, hook := range hooks {
		hooknum := HookNameToHookID[hook]
		priority := nftables.ChainPriority(c.priority)
		chain := c.conn.AddChain(&nftables.Chain{
			Name:     c.chainName + "-" + hook,
			Table:    c.table,
			Type:     nftables.ChainTypeFilter,
			Hooknum:  &hooknum,
			Priority: &priority,
		})

		namedCounter := nftables.NamedObj{
			Table: c.table,
			Name:  "processed",
			Type:  nftables.ObjTypeCounter,
			Obj:   &expr.Counter{},
		}

		c.conn.AddObject(&namedCounter)

		// We flush here because we need to create a reference to the counter in the rule
		err := c.conn.Flush()
		if err != nil {
			return fmt.Errorf("nftables: failed to flush conn: %w", err)
		}

		r := &nftables.Rule{
			Table: c.table,
			Chain: chain,
			Exprs: []expr.Any{
				&expr.Objref{
					Type: int(nftables.ObjTypeCounter), // The nftables library does use the ObjType enum here, just cast it
					Name: namedCounter.Name,
				},
			},
		}

		c.conn.AddRule(r)

		c.chains[hook] = chain

		log.Debugf("nftables: ip%s chain '%s' created", c.version, chain.Name)
		// Rules and sets are created on the fly when we detect a new origin
	}

	if err := c.conn.Flush(); err != nil {
		return err
	}

	log.Debugf("nftables: ip%s table created", c.version)

	return nil
}

func (c *nftContext) init(hooks []string) error {
	if c.conn == nil {
		return nil
	}

	if c.chains == nil {
		c.chains = make(map[string]*nftables.Chain)
	}

	log.Debugf("nftables: ip%s init starting", c.version)

	var err error

	if c.setOnly {
		err = c.initSetOnly()
	} else {
		err = c.initOwnTable(hooks)
	}

	if err != nil && strings.Contains(err.Error(), "out of range") {
		return fmt.Errorf("nftables: %w. Please check the name length of tables, sets and chains. "+
			"Some legacy systems have 32 or 15 character limits. "+
			"For example, use 'crowdsec-set' instead of 'crowdsec-blacklists'", err)
	}

	return err
}

func (c *nftContext) lookupTable() (*nftables.Table, error) {
	tables, err := c.conn.ListTables()
	if err != nil {
		return nil, err
	}

	for _, t := range tables {
		if t.Name == c.tableName {
			return t, nil
		}
	}

	return nil, fmt.Errorf("nftables: could not find table '%s'", c.tableName)
}

func (c *nftContext) createRule(chain *nftables.Chain, set *nftables.Set,
	denyLog bool, denyLogPrefix string, denyAction string,
) (*nftables.Rule, error) {
	namedCounter := nftables.NamedObj{
		Table: c.table,
		Name:  set.Name,
		Type:  nftables.ObjTypeCounter,
		Obj:   &expr.Counter{},
	}

	c.conn.AddObject(&namedCounter)

	// We flush here because we need to create a reference to the counter in the rule
	if err := c.conn.Flush(); err != nil {
		return nil, fmt.Errorf("nftables: failed to flush conn: %w", err)
	}

	r := &nftables.Rule{
		Table:    c.table,
		Chain:    chain,
		Exprs:    []expr.Any{},
		UserData: []byte(set.Name),
	}
	// [ payload load 4b @ network header + 16 => reg 1 ]
	r.Exprs = append(r.Exprs, &expr.Payload{
		DestRegister: 1,
		Base:         expr.PayloadBaseNetworkHeader,
		Offset:       c.payloadOffset,
		Len:          c.payloadLength,
	})
	// [ lookup reg 1 set whitelist ]
	r.Exprs = append(r.Exprs, &expr.Lookup{
		SourceRegister: 1,
		SetName:        set.Name,
		SetID:          set.ID,
	})

	r.Exprs = append(r.Exprs, &expr.Objref{
		Type: int(nftables.ObjTypeCounter), // The nftables library does use the ObjType enum here, just cast it
		Name: namedCounter.Name,
	})

	if denyLog {
		r.Exprs = append(r.Exprs, &expr.Log{
			Key:  1 << unix.NFTA_LOG_PREFIX,
			Data: []byte(denyLogPrefix),
		})
	}

	action := strings.ToUpper(denyAction)
	if action == "" {
		action = "DROP"
	}

	switch action {
	case "DROP":
		r.Exprs = append(r.Exprs, &expr.Verdict{
			Kind: expr.VerdictDrop,
		})
	case "REJECT":
		r.Exprs = append(r.Exprs, &expr.Reject{
			Type: unix.NFT_REJECT_ICMP_UNREACH,
			Code: unix.NFT_REJECT_ICMPX_ADMIN_PROHIBITED,
		})
	default:
		return nil, fmt.Errorf("invalid deny_action '%s', must be one of DROP, REJECT", action)
	}

	log.Tracef("using '%s' as deny_action", action)

	return r, nil
}

// deleteElementChunk removes els from one set. If the chunk is rejected (typically ENOENT: an
// element's kernel timeout fired between the membership read and the delete), it is retried one
// element at a time in the same set only, and a missing element is not an error.
func (c *nftContext) deleteElementChunk(set *nftables.Set, els []nftables.SetElement) error {
	log.Debugf("removing %d ip%s elements from set %s", len(els), c.version, set.Name)

	if err := c.conn.SetDeleteElements(set, els); err != nil {
		return fmt.Errorf("failed to remove ip%s elements from set: %w", c.version, err)
	}

	err := c.conn.Flush()
	if err == nil {
		return nil
	}

	if len(els) == 1 {
		if errors.Is(err, unix.ENOENT) {
			log.Debugf("deleting %s from set %s: already gone", reprIP(els[0].Key), set.Name)
		} else {
			log.Warnf("deleting %s from set %s, failed to flush: %s", reprIP(els[0].Key), set.Name, err)
		}

		return nil
	}

	log.Debugf("failed to flush chunk of %d elements in set %s, will retry each one: %s", len(els), set.Name, err)

	for i := range els {
		if err := c.deleteElementChunk(set, els[i:i+1]); err != nil {
			return err
		}
	}

	return nil
}

func (c *nftContext) deleteElements(set *nftables.Set, els []nftables.SetElement) error {
	if len(els) <= chunkSize {
		return c.deleteElementChunk(set, els)
	}

	log.Debugf("splitting %d elements into chunks of %d", len(els), chunkSize)

	for _, chunk := range slicetools.Chunks(els, chunkSize) {
		if err := c.deleteElementChunk(set, chunk); err != nil {
			return err
		}
	}

	return nil
}

// setName is the kernel name of the set that holds origin's elements (keyed as in c.sets).
func (c *nftContext) setName(origin string) string {
	if c.setOnly {
		return c.blacklists
	}

	return fmt.Sprintf("%s-%s", c.blacklists, origin)
}

func (c *nftContext) addElements(els map[string][]nftables.SetElement) error {
	for origin, set := range c.sets {
		setName := c.setName(origin)

		log.Debugf("Using %s as origin | len of IPs: %d | set name is %s", origin, len(els[origin]), setName)

		for _, chunk := range slicetools.Chunks(els[origin], chunkSize) {
			log.Debugf("adding %d ip%s elements to set %s", len(chunk), c.version, setName)
			c.addElementChunk(set, setName, chunk)
		}
	}

	return nil
}

// addElementChunk writes els to set. A failed flush is retried once; if it
// still fails the chunk is bisected so one bad element cannot drop the rest
// of the set or the remaining sets. Offending elements are logged at warn.
func (c *nftContext) addElementChunk(set *nftables.Set, setName string, els []nftables.SetElement) {
	recoverAddChunk(els, func(chunk []nftables.SetElement) error {
		if err := c.conn.SetAddElements(set, chunk); err != nil {
			return fmt.Errorf("failed to add ip%s elements to set: %w", c.version, err)
		}

		if err := c.conn.Flush(); err != nil {
			return fmt.Errorf("failed to flush ip%s conn: %w", c.version, err)
		}

		return nil
	}, setName, c.version)
}

// recoverAddChunk tries to add els, retries a failed attempt once, then
// bisects. tryAdd must be safe to call again after a failure (the nftables
// conn clears its queued messages on Flush).
func recoverAddChunk(els []nftables.SetElement, tryAdd func([]nftables.SetElement) error, setName, version string) {
	if len(els) == 0 {
		return
	}

	err := tryAdd(els)
	if err == nil {
		return
	}

	log.Debugf("failed to flush add of %d ip%s elements to set %s, retrying once: %s", len(els), version, setName, err)

	err = tryAdd(els)
	if err == nil {
		return
	}

	if len(els) == 1 {
		log.Warnf("adding %s to set %s failed: %s", reprIP(els[0].Key), setName, err)
		return
	}

	log.Debugf("retry failed for chunk of %d ip%s elements in set %s, bisecting: %s", len(els), version, setName, err)

	mid := len(els) / 2
	recoverAddChunk(els[:mid], tryAdd, setName, version)
	recoverAddChunk(els[mid:], tryAdd, setName, version)
}

func (c *nftContext) shutDown() error {
	if c.conn == nil {
		return nil
	}

	if c.setOnly {
		// Flush blacklist4 set empty
		log.Infof("flushing '%s' set in '%s' table", c.sets[c.blacklists].Name, c.table.Name)
		c.conn.FlushSet(c.sets[c.blacklists])
	} else {
		log.Infof("removing '%s' table", c.table.Name)
		c.conn.DelTable(c.table)
	}

	return c.conn.Flush()
}
