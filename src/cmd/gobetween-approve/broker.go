package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/yyyar/gobetween/server/modules/approval"
)

// The administrator explicitly opts in after starting or unlocking the app.
type config struct {
	Listen     string   `json:"listen"`
	GatewayIP  string   `json:"gateway_ip"`
	SecretFile string   `json:"secret_file"`
	LogFile    string   `json:"log_file"`
	MaxPending int      `json:"max_pending"`
	WorkStart  string   `json:"work_start"`
	WorkEnd    string   `json:"work_end"`
}

type workHours struct { start, end int; enabled bool }

func parseClock(s string) (int,error) {
	if len(s)!=5 || s[2]!=':' { return 0,errors.New("use HH:MM") }
	h,e1:=strconv.Atoi(s[:2]); m,e2:=strconv.Atoi(s[3:])
	if e1!=nil || e2!=nil || h<0 || h>23 || m<0 || m>59 || fmt.Sprintf("%02d:%02d",h,m)!=s { return 0,errors.New("use HH:MM") }
	return h*60+m,nil
}
func parseHours(start,end string) (workHours,error) {
	if start=="" && end=="" { return workHours{},nil }
	a,e1:=parseClock(start); b,e2:=parseClock(end)
	if e1!=nil || e2!=nil || a>=b { return workHours{},errors.New("work_start/work_end must be a same-day increasing HH:MM pair") }
	return workHours{a,b,true},nil
}
func (h workHours) allows(t time.Time) bool {
	if !h.enabled { return true }
	n:=t.Hour()*60+t.Minute()
	return t.Weekday()!=time.Saturday && t.Weekday()!=time.Sunday && n>=h.start && n<h.end
}
func (h workHours) cutoff(t time.Time) time.Time {
	return time.Date(t.Year(),t.Month(),t.Day(),h.end/60,h.end%60,0,0,t.Location())
}

func parseIP(s string) (netip.Addr,error) {
	a,err:=netip.ParseAddr(s)
	if err!=nil || a.Zone()!="" { return netip.Addr{},errors.New("invalid IP address") }
	return a.Unmap(),nil
}
func endpoint(s string) (netip.Addr,uint16,error) {
	h,p,err:=net.SplitHostPort(s)
	if err!=nil { return netip.Addr{},0,err }
	a,err:=parseIP(h)
	n,perr:=strconv.ParseUint(p,10,16)
	if err!=nil || perr!=nil || n==0 { return netip.Addr{},0,errors.New("invalid endpoint") }
	return a,uint16(n),nil
}

func loadConfig(path string) (config,netip.Addr,approval.Key,workHours,error) {
	var c config
	var key approval.Key
	f,err:=os.Open(path)
	if err!=nil { return c,netip.Addr{},key,workHours{},errors.New("cannot open config") }
	defer f.Close()
	raw,err:=io.ReadAll(io.LimitReader(f,65537))
	if err!=nil || len(raw)>65536 { return c,netip.Addr{},key,workHours{},errors.New("cannot read config or config too large") }
	d:=json.NewDecoder(strings.NewReader(string(raw))); d.DisallowUnknownFields()
	if err=d.Decode(&c);err!=nil { return c,netip.Addr{},key,workHours{},errors.New("invalid JSON config") }
	var extra any
	if d.Decode(&extra)!=io.EOF { return c,netip.Addr{},key,workHours{},errors.New("trailing config data") }
	listen,_,err:=endpoint(c.Listen)
	gateway,gerr:=parseIP(c.GatewayIP)
	if err!=nil || gerr!=nil || listen.IsUnspecified() || listen.IsMulticast() || gateway.IsUnspecified() || gateway.IsMulticast() {
		return c,netip.Addr{},key,workHours{},errors.New("listen and gateway_ip require explicit numeric unicast IP; listen needs a port")
	}
	if c.MaxPending==0 { c.MaxPending=3 }
	if c.MaxPending<1 || c.MaxPending>32 || c.SecretFile=="" { return c,netip.Addr{},key,workHours{},errors.New("max_pending must be 1..32 and secret_file required") }
	if c.LogFile=="" { c.LogFile="approve.log" }
	absoluteConfig,err:=filepath.Abs(path)
	if err!=nil { return c,netip.Addr{},key,workHours{},err }
	dir:=filepath.Dir(absoluteConfig)
	if !filepath.IsAbs(c.SecretFile) { c.SecretFile=filepath.Join(dir,c.SecretFile) }
	if !filepath.IsAbs(c.LogFile) { c.LogFile=filepath.Join(dir,c.LogFile) }
	if strings.EqualFold(filepath.Clean(c.SecretFile),filepath.Clean(c.LogFile)) ||
		strings.EqualFold(filepath.Clean(absoluteConfig),filepath.Clean(c.LogFile)) {
		return c,netip.Addr{},key,workHours{},errors.New("log file must be distinct from config and secret")
	}
	// Existing aliases (hard links, junctions) also must not overlap either input.
	if logInfo,e:=os.Stat(c.LogFile);e==nil {
		for _,p:=range []string{absoluteConfig,c.SecretFile} {
			if input,err:=os.Stat(p);err==nil && os.SameFile(logInfo,input) {
				return c,netip.Addr{},key,workHours{},errors.New("log overlaps config or secret")
			}
		}
	} else if !os.IsNotExist(e) { return c,netip.Addr{},key,workHours{},errors.New("cannot inspect log file") }
	hours,err:=parseHours(c.WorkStart,c.WorkEnd)
	if err!=nil { return c,netip.Addr{},key,workHours{},err }
	key,err=approval.ReadKey(c.SecretFile)
	return c,gateway,key,hours,err
}

// A broker is constructed for ONE authenticated gateway. Its grants are never
// persisted, and each grant is bound to the full route and normalized source IP.
type routeKey struct { publication, listener, client string }
type ticket struct {
	req approval.Request
	scope routeKey
	deadline time.Time
	result chan decision
}
type decision struct { allow bool; epoch uint64; why string }
type grant struct { until, wallUntil time.Time }
type broker struct {
	mu sync.Mutex
	now func() time.Time
	// Set once, before the production listener starts. Tests inject an independent
	// session observation; nil is used only by non-Windows policy fixtures.
	sessionReady func() bool
	log *log.Logger
	hours workHours
	limit int
	armed, available bool
	armedYear, armedDay int
	epoch uint64
	queue []*ticket
	grants map[routeKey]grant
	seen map[string]time.Time
}
const maxReplayEntries=4096
const maxGrantEntries=512

func newBroker(limit int,hours workHours,logger *log.Logger) *broker {
	return &broker{now:time.Now,log:logger,hours:hours,limit:limit,
		grants:map[routeKey]grant{},seen:map[string]time.Time{}}
}
func (b *broker) event(format string,args ...any) error {
	if b.log!=nil { return b.log.Output(2,fmt.Sprintf(format,args...)) };return nil
}
func (b *broker) dropLocked(reason string) {
	b.armed=false
	b.epoch++
	clear(b.grants)
	for _,p:=range b.queue { p.result<-decision{false,b.epoch,reason} }
	b.queue=nil
	b.event("paused reason=%q",reason)
}
func (b *broker) availableSet(yes bool) {
	b.mu.Lock(); defer b.mu.Unlock()
	b.available=yes
	if !yes { b.dropLocked("unavailable/locked") }
}
// A fresh worker-side observation can only TAKE AWAY authority. Positive
// observations never restore availability, arm ASK, or recover revoked grants.
func (b *broker) sessionOKLocked() bool {
	if b.sessionReady==nil || b.sessionReady(){ return true }
	if b.available || b.armed || len(b.grants)!=0 || len(b.queue)!=0 {
		b.available=false
		b.dropLocked("session not active or Default desktop unavailable")
	}
	return false
}
func (b *broker) arm() bool {
	b.mu.Lock(); defer b.mu.Unlock()
	if !b.available || !b.sessionOKLocked() || !b.hours.allows(b.now()) { return false }
	if b.event("armed")!=nil { b.dropLocked("audit unavailable");return false }
	// Audit I/O may have delayed the first observation.
	if !b.sessionOKLocked() {return false}
	now:=b.now()
	if !b.hours.allows(now) {b.dropLocked("outside work hours");return false}
	b.armed=true; b.armedYear=now.Year(); b.armedDay=now.YearDay()
	return true
}
func (b *broker) pause() { b.mu.Lock(); defer b.mu.Unlock(); b.dropLocked("operator pause") }
func (b *broker) revoke() {
	b.mu.Lock(); defer b.mu.Unlock()
	b.epoch++
	clear(b.grants)
	for _,p:=range b.queue { p.result<-decision{false,b.epoch,"revoked"} }
	b.queue=nil
	b.event("all grants revoked")
}
func (b *broker) activeLocked(now time.Time) bool {
	if !b.available || !b.armed { return false }
	if !b.hours.allows(now) || (b.hours.enabled && (now.Year()!=b.armedYear || now.YearDay()!=b.armedDay)) {
		b.dropLocked("outside work hours")
		return false
	}
	return true
}
func (b *broker) sweepLocked(now time.Time) {
	b.activeLocked(now)
	for k,g:=range b.grants {
		if !now.Before(g.until) || !now.Round(0).Before(g.wallUntil) { delete(b.grants,k) }
	}
	for id,t:=range b.seen { if !now.Round(0).Before(t) { delete(b.seen,id) } }
	q:=b.queue[:0]
	for _,p:=range b.queue {
		if !now.Before(p.deadline) { p.result<-decision{false,b.epoch,"request expired"} } else { q=append(q,p) }
	}
	b.queue=q
}
func safePublication(s string) bool {
	if strings.TrimSpace(s)!=s || s=="" { return false }
	for _,r:=range s { if unicode.IsControl(r) || unicode.In(r,unicode.Cf) { return false } }
	return true
}
func requestScope(r approval.Request) (routeKey,error) {
	if !safePublication(r.Publication) { return routeKey{},errors.New("invalid publication") }
	src,_,err:=endpoint(r.Remote)
	dst,port,e2:=endpoint(r.Local)
	if err!=nil || e2!=nil || src.IsUnspecified() || src.IsMulticast() { return routeKey{},errors.New("invalid relay metadata") }
	return routeKey{r.Publication,net.JoinHostPort(dst.String(),strconv.Itoa(int(port))),src.String()},nil
}
func (b *broker) submit(r approval.Request,deadline time.Time) *ticket {
	p:=&ticket{req:r,deadline:deadline,result:make(chan decision,1)}
	scope,err:=requestScope(r);p.scope=scope
	b.mu.Lock();defer b.mu.Unlock()
	now:=b.now()
	b.sweepLocked(now)
	immediate:=func(allow bool,why string)*ticket {p.result<-decision{allow,b.epoch,why};return p}
	if err!=nil { return immediate(false,"invalid relay metadata") }
	if !now.Before(deadline) { return immediate(false,"request expired") }
	if _,ok:=b.seen[r.ID];ok { return immediate(false,"replay") }
	if len(b.seen)>=maxReplayEntries { return immediate(false,"replay cache full") }
	b.seen[r.ID]=now.Round(0).Add(10*time.Minute)
	if !b.activeLocked(now) || !b.sessionOKLocked() { return immediate(false,"paused or unavailable") }
	now=b.now();b.sweepLocked(now)
	if !b.activeLocked(now) || !now.Before(deadline) { return immediate(false,"expired or invalidated") }
	if _,ok:=b.grants[scope];ok { return immediate(true,"cached grant") }
	if len(b.queue)>=b.limit { return immediate(false,"queue full") }
	b.queue=append(b.queue,p)
	b.event("request id=%q publication=%q listener=%q client=%q",r.ID,scope.publication,scope.listener,scope.client)
	return p
}
// Cancel only the matching request; sending a deny to its buffered channel
// releases a listener even if the operator's view still contains that ID.
func (b *broker) cancel(target *ticket) {
	b.mu.Lock(); defer b.mu.Unlock()
	for i,p:=range b.queue {
		if p==target {
			b.queue=append(b.queue[:i],b.queue[i+1:]...)
			p.result<-decision{false,b.epoch,"connection closed"}
			return
		}
	}
}
func (b *broker) state() (bool,bool,int,int,*ticket) {
	b.mu.Lock(); defer b.mu.Unlock()
	b.sweepLocked(b.now())
	var p *ticket
	if len(b.queue)>0 { p=b.queue[0] }
	return b.armed,b.available,len(b.grants),len(b.queue),p
}
func permittedDuration(d time.Duration) bool {
	return d==5*time.Minute || d==15*time.Minute || d==30*time.Minute || d==60*time.Minute
}
func (b *broker) resolve(id string,allow bool,duration time.Duration) bool {
	b.mu.Lock(); defer b.mu.Unlock()
	now:=b.now(); b.sweepLocked(now)
	if !b.activeLocked(now) || !b.sessionOKLocked() { return false }
	now=b.now();b.sweepLocked(now)
	if !b.activeLocked(now) {return false}
	var p *ticket
	for i,q:=range b.queue {
		if q.req.ID==id { p=q; b.queue=append(b.queue[:i],b.queue[i+1:]...);break }
	}
	if p==nil { return false } // never apply a click to a replacement request
	why:="operator denied"
	if allow {
		why="operator approved once"
		if duration!=0 {
			if !permittedDuration(duration) || len(b.grants)>=maxGrantEntries {
				p.result<-decision{false,b.epoch,"grant rejected"}; return false
			}
			until:=now.Add(duration); wall:=until.Round(0)
			if b.hours.enabled && b.hours.cutoff(now).Before(wall) { wall=b.hours.cutoff(now) }
			// Record the operator's actual consent before publishing authority or
			// notifying any parallel ticket. It must exist even if the original
			// gateway connection vanishes before reply() is called.
			if err:=b.event("grant consent id=%q publication=%q listener=%q client=%q duration=%q selected_at=%q expires_at=%q",p.req.ID,p.scope.publication,p.scope.listener,p.scope.client,duration.String(),now.Round(0).Format(time.RFC3339Nano),wall.Format(time.RFC3339Nano));err!=nil {
				b.dropLocked("audit unavailable creating grant")
				p.result<-decision{false,b.epoch,"grant audit unavailable"}
				return false
			}
			// Recheck after the possibly slow audit write. An extracted ticket
			// is no longer in queue and therefore must be denied explicitly.
			ready:=b.sessionOKLocked()
			fresh:=b.now();b.sweepLocked(fresh)
			if !ready || !b.activeLocked(fresh) || !fresh.Before(p.deadline) || !fresh.Before(until) || !fresh.Round(0).Before(wall){
				p.result<-decision{false,b.epoch,"grant expired or invalidated"}
				b.event("grant not published id=%q reason=%q",p.req.ID,"expired or invalidated")
				return false
			}
			b.grants[p.scope]=grant{until,wall}
			why="operator approved fixed "+duration.String()
		}
	}
	p.result<-decision{allow,b.epoch,why}
	if allow && duration!=0 {
		// Already queued parallel reconnects to the same scope can use the grant.
		q:=b.queue[:0]
		for _,other:=range b.queue {
			if other.scope==p.scope { other.result<-decision{true,b.epoch,"cached grant"} } else { q=append(q,other) }
		}
		b.queue=q
	}
	return true
}

// Empty result means the allow is still valid. WTS state and input desktop are
// queried by the worker under the broker lock, not inferred from a UI timer.
func (b *broker) invalidAllowLocked(p *ticket,d decision) string {
	if !b.available || !b.armed || d.epoch!=b.epoch {return "expired or invalidated"}
	if !b.sessionOKLocked(){return "session unavailable"}
	now:=b.now();b.sweepLocked(now)
	_,grantPresent:=b.grants[p.scope]
	if !b.activeLocked(now) || !now.Before(p.deadline) || d.epoch!=b.epoch || (d.why=="cached grant" && !grantPresent){
		return "expired or invalidated"
	}
	return ""
}

// Re-check immediately before signing a response. Pause/revoke/lock invalidate
// decisions even if selected but not yet delivered. A bounded write under mutex
// gives those operations a well-defined ordering against a signed allow.
func (b *broker) reply(c net.Conn,key approval.Key,p *ticket,d decision) error {
	b.mu.Lock(); defer b.mu.Unlock()
	now:=b.now()
	b.sweepLocked(now)
	if d.allow {if why:=b.invalidAllowLocked(p,d);why!="" {d.allow=false;d.why=why}}
	resp:=approval.Response{Version:approval.Version,ID:p.req.ID,Decision:"deny"}
	if d.allow { resp.Decision="allow" }
	// Record the intent before issuing an allow. A failed audit write cannot
	// be treated as successful access control; invalidate every cached grant.
	if err:=b.event("intent decision=%s reason=%q id=%q publication=%q listener=%q client=%q",resp.Decision,d.why,p.req.ID,p.scope.publication,p.scope.listener,p.scope.client);err!=nil {
		b.dropLocked("audit unavailable")
		d.allow=false;d.why="audit unavailable";resp.Decision="deny"
	}
	until:=now.Add(250*time.Millisecond)
	if p.deadline.Before(until) { until=p.deadline }
	if d.allow {
		// The socket itself must not extend past the work-hours or grant cutoff
		// even if a fresh local session query stalls.
		if b.hours.enabled && b.hours.cutoff(now).Before(until){until=b.hours.cutoff(now)}
		if g,ok:=b.grants[p.scope];ok && d.why=="cached grant" {
			if g.until.Before(until){until=g.until}
			if g.wallUntil.Before(until){until=g.wallUntil}
		}
	}
	if err:=c.SetWriteDeadline(until);err!=nil { return err }
	if d.allow {
		// No audit write or UI notification dependency between this successful
		// fresh check and signing. If the earlier intent became invalid, only
		// a deny may be emitted.
		if why:=b.invalidAllowLocked(p,d);why!="" {
			d.allow=false;d.why=why;resp.Decision="deny"
			if err:=b.event("intent revised decision=deny reason=%q id=%q",why,p.req.ID);err!=nil {b.dropLocked("audit unavailable")}
		}
	}
	err:=approval.WriteResponse(c,key,resp)
	if auditErr:=b.event("delivery decision=%s reason=%q id=%q publication=%q listener=%q client=%q delivered=%t",resp.Decision,d.why,p.req.ID,p.scope.publication,p.scope.listener,p.scope.client,err==nil);auditErr!=nil {
		b.dropLocked("audit unavailable after delivery")
	}
	return err
}

type listener struct {
	net.Listener
	gateway netip.Addr
	key approval.Key
	b *broker
	slots chan struct{}
	done chan struct{}
}
func startListener(l net.Listener,gateway netip.Addr,key approval.Key,b *broker) *listener {
	s:=&listener{Listener:l,gateway:gateway,key:key,b:b,slots:make(chan struct{},b.limit+4),done:make(chan struct{})}
	go s.serve()
	return s
}
func (s *listener) serve() {
	defer close(s.done)
	for {
		c,err:=s.Accept()
		if err!=nil { s.b.availableSet(false); return }
		peer,_,err:=endpoint(c.RemoteAddr().String())
		if err!=nil || peer!=s.gateway { c.Close();s.b.event("rejected unauthorized gateway address");continue }
		select {
		case s.slots<-struct{}{}:go func(){defer func(){<-s.slots}();s.handle(c)}()
		default:c.Close();s.b.event("rejected incoming connection limit")
		}
	}
}
func (s *listener) handle(c net.Conn) {
	defer c.Close()
	start:=time.Now()
	if err:=c.SetReadDeadline(start.Add(3*time.Second));err!=nil { return }
	r,err:=approval.ReadRequest(c,s.key)
	if err!=nil { s.b.event("rejected unauthenticated or invalid request");return }
	deadline:=start.Add(time.Duration(r.RemainingMS)*time.Millisecond)
	p:=s.b.submit(r,deadline)
	if err:=c.SetReadDeadline(deadline);err!=nil { s.b.cancel(p);return }
	closed:=make(chan struct{})
	go func(){var x [1]byte;_,_=c.Read(x[:]);close(closed)}() // only one request is legal
	timer:=time.NewTimer(time.Until(deadline));defer timer.Stop()
	select {
	case d:=<-p.result:
		select {case <-closed:s.b.cancel(p);return;default:}
		_ = s.b.reply(c,s.key,p,d)
	case <-closed:s.b.cancel(p)
	case <-timer.C:s.b.cancel(p)
	}
}
