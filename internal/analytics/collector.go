// Package analytics records best-effort operational connection statistics.
package analytics

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"arkkvm.com/arkkvm-cloud/internal/service"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

type Locator interface {
	Lookup(netip.Addr) (service.IPLocation, error)
}
type observation struct {
	kind, id, ip string
	connected    time.Time
	closedAt     time.Time
	flushedAt    time.Time
	lifetime     context.Context
}
type locationCache struct {
	value   string
	expires time.Time
}
type Collector struct {
	sequence uint64
	mu       sync.Mutex
	active   map[string]observation
	db       *gorm.DB
	geo      Locator
	source   string
	log      *slog.Logger
	zone     *time.Location
	cache    map[string]locationCache
}

func New(db *gorm.DB, geo Locator, source string, log *slog.Logger) *Collector {
	return &Collector{active: make(map[string]observation), db: db, geo: geo, source: source, log: log, zone: time.FixedZone("Asia/Shanghai", 8*3600), cache: make(map[string]locationCache)}
}

// Track performs no database or geography work on the signaling goroutine.
// The bounded map is a coalescing buffer. Overflow is logged, never blocks control.
func (c *Collector) Track(kind, id, ip string, lifetime context.Context) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sequence++
	key := fmt.Sprintf("%s:%s:%d", kind, id, c.sequence)
	if len(c.active) >= 10000 {
		c.log.Warn("analytics connection buffer full")
		return
	}
	c.active[key] = observation{kind: kind, id: id, ip: ip, connected: time.Now().UTC(), lifetime: lifetime}
	context.AfterFunc(lifetime, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		if value, ok := c.active[key]; ok {
			value.closedAt = time.Now().UTC()
			c.active[key] = value
		}
	})
}

type snapshot struct {
	Source      string `gorm:"primaryKey"`
	SubjectType string `gorm:"primaryKey"`
	SubjectID   string `gorm:"primaryKey"`
	ConnectedAt int64
	ObservedAt  int64
	Region      string
}

func (snapshot) TableName() string { return "analytics_connection_snapshot" }

type daily struct {
	Source          string `gorm:"primaryKey"`
	SubjectType     string `gorm:"primaryKey"`
	ActivityDate    string `gorm:"primaryKey"`
	SubjectID       string `gorm:"primaryKey"`
	FirstObservedAt int64
	LastObservedAt  int64
	Region          string
}

func (daily) TableName() string { return "analytics_activity_day" }
func (c *Collector) region(ip string) string {
	if cached, ok := c.cache[ip]; ok && time.Now().Before(cached.expires) {
		return cached.value
	}
	value := c.lookup(ip)
	if len(c.cache) >= 4096 {
		c.cache = make(map[string]locationCache)
	}
	c.cache[ip] = locationCache{value, time.Now().Add(time.Hour)}
	return value
}
func (c *Collector) lookup(ip string) string {
	addr, err := netip.ParseAddr(ip)
	if err != nil || !service.IsPublicIP(addr) || c.geo == nil {
		return ""
	}
	location, err := c.geo.Lookup(addr)
	if err != nil {
		return ""
	}
	parts := []string{}
	for _, p := range []*string{location.Country, location.Region, location.City} {
		if p != nil && *p != "" {
			parts = append(parts, *p)
		}
	}
	return strings.Join(parts, " · ")
}
func (c *Collector) Run(ctx context.Context) {
	timer := time.NewTicker(30 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			c.flush(ctx, now)
		}
	}
}
func (c *Collector) flush(ctx context.Context, now time.Time) {
	c.mu.Lock()
	items := make(map[string]observation, len(c.active))
	for k, v := range c.active {
		items[k] = v
	}
	c.mu.Unlock()
	// Coalesce multi-tab and reconnect observations by subject/day. Keep connection time separate from observation time.
	snapshots := map[string]snapshot{}
	days := map[string]daily{}
	ordered := make([]observation, 0, len(items))
	for _, v := range items {
		ordered = append(ordered, v)
	}
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].connected.Before(ordered[j].connected) })
	for _, v := range ordered {
		observed := now
		if !v.closedAt.IsZero() {
			observed = v.closedAt
		}
		region := c.region(v.ip)
		key := v.kind + ":" + v.id
		s := snapshot{c.source, v.kind, v.id, v.connected.UnixMilli(), observed.UnixMilli(), region}
		if old, ok := snapshots[key]; !ok || s.ConnectedAt > old.ConnectedAt {
			snapshots[key] = s
		}
		// Include the connection day even if the socket disconnected before this flush.
		since := v.flushedAt
		if since.IsZero() {
			since = v.connected
		}
		times := []time.Time{since, observed}
		firstDay := since.In(c.zone)
		midnight := time.Date(firstDay.Year(), firstDay.Month(), firstDay.Day(), 0, 0, 0, 0, c.zone).AddDate(0, 0, 1)
		for next := midnight; next.Before(observed); next = next.AddDate(0, 0, 1) {
			times = append(times, next)
		}
		for _, t := range times {
			day := t.In(c.zone).Format("2006-01-02")
			dk := key + ":" + day
			at := t.UnixMilli()
			old, ok := days[dk]
			if !ok {
				days[dk] = daily{c.source, v.kind, day, v.id, at, at, region}
			} else {
				if at < old.FirstObservedAt {
					old.FirstObservedAt = at
				}
				if at >= old.LastObservedAt {
					old.LastObservedAt = at
					old.Region = region
				}
				days[dk] = old
			}
		}
	}
	if len(items) == 0 {
		return
	}
	ss := make([]snapshot, 0, len(snapshots))
	for _, v := range snapshots {
		ss = append(ss, v)
	}
	dd := make([]daily, 0, len(days))
	for _, v := range days {
		dd = append(dd, v)
	}
	sort.Slice(ss, func(i, j int) bool { return ss[i].SubjectType+ss[i].SubjectID < ss[j].SubjectType+ss[j].SubjectID })
	sort.Slice(dd, func(i, j int) bool {
		return dd[i].SubjectType+dd[i].ActivityDate+dd[i].SubjectID < dd[j].SubjectType+dd[j].ActivityDate+dd[j].SubjectID
	})
	writeCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	err := c.db.WithContext(writeCtx).Transaction(func(tx *gorm.DB) error {
		// Expressions use MySQL 5.7-compatible conditional updates, ordered before time columns.
		update := clause.Set{
			{Column: clause.Column{Name: "region"}, Value: gorm.Expr("IF(VALUES(connected_at) >= connected_at, VALUES(region), region)")},
			{Column: clause.Column{Name: "connected_at"}, Value: gorm.Expr("GREATEST(connected_at, VALUES(connected_at))")},
			{Column: clause.Column{Name: "observed_at"}, Value: gorm.Expr("GREATEST(observed_at, VALUES(observed_at))")},
		}
		if err := tx.Clauses(clause.OnConflict{DoUpdates: update}).CreateInBatches(ss, 200).Error; err != nil {
			return err
		}
		update = clause.Set{
			{Column: clause.Column{Name: "region"}, Value: gorm.Expr("IF(VALUES(last_observed_at) >= last_observed_at, VALUES(region), region)")},
			{Column: clause.Column{Name: "first_observed_at"}, Value: gorm.Expr("LEAST(first_observed_at, VALUES(first_observed_at))")},
			{Column: clause.Column{Name: "last_observed_at"}, Value: gorm.Expr("GREATEST(last_observed_at, VALUES(last_observed_at))")},
		}
		return tx.Clauses(clause.OnConflict{DoUpdates: update}).CreateInBatches(dd, 200).Error
	})
	if err != nil {
		c.log.Warn("analytics batch persistence failed; retained for retry")
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, v := range items {
		current, ok := c.active[k]
		if !ok {
			continue
		}
		if !v.closedAt.IsZero() {
			delete(c.active, k)
		} else {
			current.flushedAt = now
			c.active[k] = current
		}
	}
}
