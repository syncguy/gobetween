package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"errors"
	"log"
	"strings"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	gobconfig "github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/manager"
	"github.com/yyyar/gobetween/metrics"
	"github.com/yyyar/gobetween/server/modules/approval"
	"github.com/yyyar/gobetween/utils/codec"
)

func sampleRequest(n int,publication,local,remote string) approval.Request {
	return approval.Request{Version:approval.Version,ID:fmt.Sprintf("%032x",n),Publication:publication,Local:local,Remote:remote,RemainingMS:30000}
}
func take(t *testing.T,p *ticket,want bool) {
	t.Helper()
	select{case r:=<-p.result:if r.allow!=want {t.Fatalf("decision=%v want=%t",r,want)}
	default:t.Fatal("missing decision")}
}
func waitPending(t *testing.T,b *broker)*ticket {
	t.Helper()
	until:=time.Now().Add(2500*time.Millisecond)
	for time.Now().Before(until) {
		_,_,_,_,p:=b.state()
		if p!=nil{return p}
		time.Sleep(10*time.Millisecond)
	}
	t.Fatal("missing pending request");return nil
}
func assertPending(t *testing.T,p *ticket) {
	t.Helper()
	select{case d:=<-p.result:t.Fatal("unexpected decision",d);default:}
}
func testKey() approval.Key {var k approval.Key;k[0]=0x34;k[31]=0x9a;return k}

func TestGrantLifecycle(t *testing.T) {
	now:=time.Date(2026,1,5,10,0,0,0,time.UTC)
	b:=newBroker(3,workHours{},nil);b.now=func()time.Time{return now}
	makeTicket:=func(n int,p,l,r string)*ticket{return b.submit(sampleRequest(n,p,l,r),now.Add(30*time.Second))}
	p:=makeTicket(1,"north","127.0.0.1:1234","192.0.2.10:1111")
	take(t,p,false) // starts paused
	b.availableSet(true);if !b.arm(){t.Fatal("arm")}
	p=makeTicket(2,"north","127.0.0.1:1234","192.0.2.10:2222")
	assertPending(t,p)
	if !b.resolve(p.req.ID,true,5*time.Minute){t.Fatal("timed grant")}
	take(t,p,true)
	now=now.Add(4*time.Minute)
	p=makeTicket(3,"north","[::ffff:127.0.0.1]:1234","[::ffff:192.0.2.10]:3333")
	take(t,p,true) // source port/canonical address changed
	for i,x:=range []struct{p,l,r string}{
		{"south","127.0.0.1:1234","192.0.2.10:1111"},
		{"north","127.0.0.1:1235","192.0.2.10:1111"},
		{"north","127.0.0.1:1234","192.0.2.11:1111"},
	}{
		p=makeTicket(4+i,x.p,x.l,x.r);assertPending(t,p)
		b.resolve(p.req.ID,false,0);take(t,p,false)
	}
	now=now.Add(time.Minute)
	p=makeTicket(7,"north","127.0.0.1:1234","192.0.2.10:4444")
	assertPending(t,p) // fixed expiry, not renewed by reconnect
	b.resolve(p.req.ID,true,0);take(t,p,true)
	p=makeTicket(8,"north","127.0.0.1:1234","192.0.2.10:5555")
	assertPending(t,p) // approve once does not cache
	b.resolve(p.req.ID,true,15*time.Minute);take(t,p,true)
	b.revoke()
	p=makeTicket(9,"north","127.0.0.1:1234","192.0.2.10:6666")
	assertPending(t,p)
	b.pause();take(t,p,false)
	p=makeTicket(10,"north","127.0.0.1:1234","192.0.2.10:7777");take(t,p,false)
	b.arm()
	p=makeTicket(11,"north","127.0.0.1:1234","192.0.2.10:8888");assertPending(t,p)
	b.resolve(p.req.ID,true,60*time.Minute);take(t,p,true)
	fresh:=newBroker(3,workHours{},nil);fresh.availableSet(true);fresh.arm()
	p=fresh.submit(sampleRequest(12,"north","127.0.0.1:1234","192.0.2.10:9999"),time.Now().Add(time.Minute))
	assertPending(t,p) // fresh process has no grants
}

func TestQueueReplayAndStaleDecision(t *testing.T) {
	now:=time.Now();b:=newBroker(1,workHours{},nil);b.now=func()time.Time{return now}
	b.availableSet(true);b.arm()
	r:=sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:123")
	p:=b.submit(r,now.Add(time.Second))
	dup:=b.submit(r,now.Add(time.Second));take(t,dup,false)
	b.cancel(dup);assertPending(t,p) // duplicate cannot cancel original
	full:=b.submit(sampleRequest(2,"south",r.Local,r.Remote),now.Add(time.Second));take(t,full,false)
	now=now.Add(time.Second)
	_,_,_,_,next:=b.state();if next!=nil{t.Fatal("expiry did not remove pending")}
	take(t,p,false)
	newp:=b.submit(sampleRequest(3,"south",r.Local,r.Remote),now.Add(time.Second))
	if b.resolve(p.req.ID,true,0){t.Fatal("stale click accepted")}
	assertPending(t,newp)
	b.cancel(newp);take(t,newp,false)
	bad:=b.submit(sampleRequest(4,"north\nsouth",r.Local,r.Remote),now.Add(time.Second));take(t,bad,false)
	bad=b.submit(sampleRequest(5,"north",r.Local,"hostname:123"),now.Add(time.Second));take(t,bad,false)

	// A clicked allow and a cached decision are not yet delivered authority;
	// recheck the epoch and expiry at actual signing.
	assertDeniedReply:=func(p *ticket,d decision){
		t.Helper()
		server,client:=net.Pipe();defer server.Close();defer client.Close()
		k:=testKey()
		done:=make(chan error,1);go func(){done<-b.reply(server,k,p,d)}()
		_ = client.SetReadDeadline(time.Now().Add(time.Second))
		resp,e:=approval.ReadResponse(client,k)
		if e!=nil||resp.Decision!="deny"||resp.ID!=p.req.ID{t.Fatal("in-flight decision not denied",resp,e)}
		if e:=<-done;e!=nil{t.Fatal(e)}
	}
	p=b.submit(sampleRequest(6,"north",r.Local,r.Remote),now.Add(time.Minute))
	b.resolve(p.req.ID,true,5*time.Minute);d:=<-p.result
	b.revoke();assertDeniedReply(p,d)
	p=b.submit(sampleRequest(7,"north",r.Local,r.Remote),now.Add(time.Minute))
	b.resolve(p.req.ID,true,5*time.Minute);take(t,p,true)
	now=now.Add(4*time.Minute+59*time.Second)
	p=b.submit(sampleRequest(8,"north",r.Local,r.Remote),now.Add(time.Minute))
	d=<-p.result;if !d.allow{t.Fatal("cache missing")}
	now=now.Add(time.Second)
	assertDeniedReply(p,d)
}

func TestScheduleAndLock(t *testing.T) {
	h,err:=parseHours("09:00","18:00");if err!=nil{t.Fatal(err)}
	for _,x:=range [][2]string{{"9:00","18:00"},{"18:00","09:00"},{"00:00","24:00"},{"","17:00"},{"09:00",""}} {
		if _,err:=parseHours(x[0],x[1]);err==nil{t.Fatal("accepted invalid hours",x)}
	}
	now:=time.Date(2026,1,5,17,59,0,0,time.UTC)
	b:=newBroker(3,h,nil);b.now=func()time.Time{return now}
	b.availableSet(true);if !b.arm(){t.Fatal("within hours")}
	p:=b.submit(sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:123"),now.Add(time.Second))
	b.resolve(p.req.ID,true,60*time.Minute);take(t,p,true)
	now=now.Add(time.Minute)
	p=b.submit(sampleRequest(2,"north","127.0.0.1:1234","192.0.2.10:124"),now.Add(time.Second));take(t,p,false)
	if b.arm(){t.Fatal("armed outside hours")}
	now=time.Date(2026,1,6,10,0,0,0,time.UTC)
	p=b.submit(sampleRequest(3,"north","127.0.0.1:1234","192.0.2.10:125"),now.Add(time.Second));take(t,p,false)
	b.arm()
	p=b.submit(sampleRequest(4,"north","127.0.0.1:1234","192.0.2.10:126"),now.Add(time.Second))
	assertPending(t,p)
	b.resolve(p.req.ID,true,5*time.Minute);take(t,p,true)
	p=b.submit(sampleRequest(5,"south","127.0.0.1:1234","192.0.2.10:127"),now.Add(time.Second))
	b.availableSet(false);take(t,p,false)
	b.availableSet(true)
	p=b.submit(sampleRequest(6,"north","127.0.0.1:1234","192.0.2.10:128"),now.Add(time.Second));take(t,p,false)
	b.arm()
	p=b.submit(sampleRequest(7,"north","127.0.0.1:1234","192.0.2.10:129"),now.Add(time.Second));assertPending(t,p)
	b.revoke();take(t,p,false)
	now=time.Date(2026,1,10,10,0,0,0,time.UTC)
	if b.arm(){t.Fatal("armed on weekend")}
}

func TestConfigGuards(t *testing.T) {
	dir:=t.TempDir();t.Chdir(dir)
	k:=testKey();raw:=hex.EncodeToString(k[:])
	if err:=os.WriteFile("key.hex",[]byte(raw),0600);err!=nil{t.Fatal(err)}
	write:=func(listen,logFile string) {
		cfg:=fmt.Sprintf("{\"listen\":%q,\"gateway_ip\":\"127.0.0.1\",\"secret_file\":\"key.hex\",\"log_file\":%q}",listen,logFile)
		if e:=os.WriteFile("approve.json",[]byte(cfg),0600);e!=nil{t.Fatal(e)}
	}
	write("127.0.0.1:1234","approve.log")
	c,ip,key,_,err:=loadConfig("approve.json")
	if err!=nil || c.MaxPending!=3 || ip.String()!="127.0.0.1" || key!=k || c.SecretFile!=filepath.Join(dir,"key.hex"){t.Fatal("valid config rejected",err)}
	for _,x:=range [][2]string{{"127.0.0.1:1234","approve.json"},{"127.0.0.1:1234","key.hex"},{"0.0.0.0:1234","approve.log"},{"localhost:1234","approve.log"}}{
		write(x[0],x[1]);if _,_,_,_,e:=loadConfig("approve.json");e==nil{t.Fatal("invalid config accepted",x)}
	}
	if os.Link("key.hex","alias.log")==nil {
		write("127.0.0.1:1234","alias.log")
		if _,_,_,_,e:=loadConfig("approve.json");e==nil{t.Fatal("hard link accepted as log")}
	} else {t.Log("hard link unavailable")}
	if got,err:=os.ReadFile("key.hex");err!=nil||string(got)!=raw{t.Fatal("secret changed")}
}

func TestAuthenticatedLoopback(t *testing.T) {
	k:=testKey();b:=newBroker(2,workHours{},nil);b.availableSet(true);b.arm()
	l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	s:=startListener(l,netip.MustParseAddr("127.0.0.1"),k,b);defer s.Close()
	client:=func(key approval.Key,timeout time.Duration)*approval.Client{
		c,e:=approval.NewClient(l.Addr().String(),key,timeout,2);if e!=nil{t.Fatal(e)};return c
	}
	c:=client(k,3*time.Second)
	call:=func(c *approval.Client,pub,remote string)<-chan error{
		result:=make(chan error,1);go func(){_,e:=c.Authorize(context.Background(),pub,"127.0.0.1:4444",remote);result<-e}();return result
	}
	result:=call(c,"north","192.0.2.10:1111");p:=waitPending(t,b)
	select{case e:=<-result:t.Fatal("decision before operator",e);default:}
	b.resolve(p.req.ID,true,5*time.Minute)
	if e:=<-result;e!=nil{t.Fatal(e)}
	if e:=<-call(c,"north","192.0.2.10:2222");e!=nil{t.Fatal("cached reconnect",e)}
	result=call(c,"south","192.0.2.10:3333");p=waitPending(t,b)
	b.resolve(p.req.ID,false,0)
	if e:=<-result;e==nil{t.Fatal("wrong publication allowed")}
	wrong:=k;wrong[0]^=1
	if e:=<-call(client(wrong,time.Second),"north","192.0.2.10:4444");e==nil{t.Fatal("wrong key accepted with cached grant")}
	if e:=<-call(c,"north","invalid:5555");e==nil{t.Fatal("invalid source accepted")}
	b.revoke()
	result=call(c,"north","192.0.2.10:6666");p=waitPending(t,b)
	b.pause();if e:=<-result;e==nil{t.Fatal("pause accepted")}
	b.arm()
	result=call(client(k,250*time.Millisecond),"north","192.0.2.10:7777");waitPending(t,b)
	if e:=<-result;e==nil{t.Fatal("timeout accepted")}
	// Correct shared secret on another listener configured for the wrong source IP is denied.
	other,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	ob:=newBroker(1,workHours{},nil);ob.availableSet(true);ob.arm()
	o:=startListener(other,netip.MustParseAddr("192.0.2.90"),k,ob);defer o.Close()
	oc,e:=approval.NewClient(other.Addr().String(),k,time.Second,1);if e!=nil{t.Fatal(e)}
	if e:=<-call(oc,"north","192.0.2.10:8888");e==nil{t.Fatal("wrong gateway accepted")}
	_,_,_,n,_:=ob.state();if n!=0{t.Fatal("wrong gateway generated prompt")}
}

// Real Gobetween config/manager and real Approve listener on one runner; no
// external hosts, actual credentials, simulated GUI clicks or production changes.
func TestGatewayApproveIntegration(t *testing.T) {
	backend,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};defer backend.Close()
	var count atomic.Int32
	go func(){for{c,e:=backend.Accept();if e!=nil{return};count.Add(1);go func(){defer c.Close();_,_=io.WriteString(c,"backend-ok");_,_=io.Copy(io.Discard,c)}()}}()
	operator,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	k:=testKey();b:=newBroker(3,workHours{},nil);b.availableSet(true);b.arm()
	s:=startListener(operator,netip.MustParseAddr("127.0.0.1"),k,b);defer s.Close()
	keyFile:=filepath.Join(t.TempDir(),"key.hex")
	if e:=os.WriteFile(keyFile,[]byte(hex.EncodeToString(k[:])),0600);e!=nil{t.Fatal(e)}
	reserve:=func()net.Listener{l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)};return l}
	nl,sl:=reserve(),reserve();north,south:=nl.Addr().String(),sl.Addr().String();nl.Close();sl.Close()
	data:=fmt.Sprintf("[defaults]\naccess_mode=\"strict\"\n[defaults.access]\ndefault=\"deny\"\nrules=[\"ask 127.0.0.1\"]\n[defaults.approval]\naddress=%q\nsecret_file=%q\ntimeout=\"4s\"\nmax_pending=3\n",operator.Addr().String(),keyFile)
	for _,p:=range []struct{name,addr string}{{"north",north},{"south",south}}{
		data+=fmt.Sprintf("[servers.%s]\nbind=%q\nprotocol=\"tcp\"\n[servers.%s.discovery]\nkind=\"static\"\nstatic_list=[%q]\n",p.name,p.addr,p.name,backend.Addr().String())
	}
	var cfg gobconfig.Config
	if e:=codec.Decode(data,&cfg,"toml");e!=nil{t.Fatal(e)}
	metrics.Start(gobconfig.MetricsConfig{Enabled:true,Bind:"127.0.0.1:0"})
	manager.Initialize(cfg)
	ready:=map[string]bool{};limit:=time.Now().Add(9*time.Second)
	for time.Now().Before(limit) {
		fs,e:=prometheus.DefaultGatherer.Gather();if e!=nil{t.Fatal(e)}
		for _,f:=range fs {
			if f.GetName()!="gobetween_server_count"{continue}
			for _,m:=range f.GetMetric(){
				if m.GetGauge().GetValue()!=1{continue}
				for _,label:=range m.GetLabel(){if label.GetName()=="server"{ready[label.GetValue()]=true}}
			}
		}
		if ready["north"]&&ready["south"]{break};time.Sleep(50*time.Millisecond)
	}
	if !ready["north"]||!ready["south"]{t.Fatal("backend discovery not ready",ready)}
	dial:=func(addr string) net.Conn {
		c,e:=net.DialTimeout("tcp",addr,time.Second);if e!=nil{t.Fatal(e)}
		t.Cleanup(func(){c.Close()});return c
	}
	expectBackend:=func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(3*time.Second));buf:=make([]byte,10)
		if _,e:=io.ReadFull(c,buf);e!=nil||string(buf)!="backend-ok"{t.Fatalf("backend not reached: %q %v",buf,e)}
		c.Close()
	}
	expectDenied:=func(c net.Conn) {
		_ = c.SetReadDeadline(time.Now().Add(3*time.Second))
		n,e:=c.Read(make([]byte,1));if n!=0||e==nil{t.Fatal("denied connection got data")}
		if ne,ok:=e.(net.Error);ok&&ne.Timeout(){t.Fatal("denied connection stayed open")}
		c.Close()
	}
	first:=dial(north);p:=waitPending(t,b)
	if p.req.Publication!="north"{t.Fatal("wrong publication")}
	_ = first.SetReadDeadline(time.Now().Add(80*time.Millisecond))
	n,e:=first.Read(make([]byte,1))
	if ne,ok:=e.(net.Error);n!=0||!ok||!ne.Timeout()||count.Load()!=0{t.Fatal("backend contacted before explicit allow",n,e,count.Load())}
	b.resolve(p.req.ID,true,5*time.Minute);expectBackend(first)
	reconnect:=dial(north);expectBackend(reconnect)
	other:=dial(south);p=waitPending(t,b)
	if p.req.Publication!="south"{t.Fatal("distinct publication did not prompt")}
	b.resolve(p.req.ID,false,0);expectDenied(other)
	b.revoke();again:=dial(north);p=waitPending(t,b);b.resolve(p.req.ID,true,0);expectBackend(again)
	b.pause();expectDenied(dial(north))
	if count.Load()!=3{t.Fatal("unexpected backend count",count.Load())}
	t.Log("actual gateway + Approve: no backend before allow, cached reconnect, distinct publication, revoke and pause PASS")
}

type intentFailWriter struct{}
func (intentFailWriter) Write(p []byte)(int,error){
	if strings.Contains(string(p),"intent decision=allow"){return 0,errors.New("simulated disk write failure")}
	return len(p),nil
}
func TestAuditFailureDenies(t *testing.T) {
	k:=testKey()
	b:=newBroker(3,workHours{},log.New(intentFailWriter{},"",0))
	b.availableSet(true);if !b.arm(){t.Fatal("arm unexpectedly failed")}
	l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	s:=startListener(l,netip.MustParseAddr("127.0.0.1"),k,b);defer s.Close()
	c,e:=approval.NewClient(l.Addr().String(),k,3*time.Second,1);if e!=nil{t.Fatal(e)}
	result:=make(chan error,1);go func(){_,e:=c.Authorize(context.Background(),"north","127.0.0.1:4444","192.0.2.10:1111");result<-e}()
	p:=waitPending(t,b)
	if !b.resolve(p.req.ID,true,5*time.Minute){t.Fatal("resolve")}
	if e:=<-result;!errors.Is(e,approval.ErrDenied){t.Fatal("expected signed deny on audit failure",e)}
	armed,_,grants,queued,_:=b.state()
	if armed||grants!=0||queued!=0{t.Fatal("audit failure retained authority")}
}


type auditHookWriter struct{
	buf bytes.Buffer
	hook func(string)error
}
func(w *auditHookWriter)Write(p []byte)(int,error){
	if w.hook!=nil {if err:=w.hook(string(p));err!=nil{return 0,err}}
	return w.buf.Write(p)
}

func TestGrantCreationAudit(t *testing.T){
	// A future Monday, 30 seconds before work cutoff. Use the fake clock to
	// ensure the logged expiry is the effective work cutoff, not five minutes.
	day:=time.Now().UTC().AddDate(0,0,7)
	for day.Weekday()!=time.Monday{day=day.AddDate(0,0,1)}
	now:=time.Date(day.Year(),day.Month(),day.Day(),17,59,30,0,time.UTC)
	hours:=workHours{start:9*60,end:18*60,enabled:true}
	w:=&auditHookWriter{};b:=newBroker(4,hours,log.New(w,"",0))
	b.now=func()time.Time{return now};b.availableSet(true);if !b.arm(){t.Fatal("arm")}
	origin:=b.submit(sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:1111"),now.Add(time.Minute))
	parallel:=b.submit(sampleRequest(2,"north","127.0.0.1:1234","192.0.2.10:2222"),now.Add(time.Minute))
	other:=b.submit(sampleRequest(3,"south","127.0.0.1:1234","192.0.2.10:3333"),now.Add(time.Minute))
	const prefix="grant consent"
	seenConsent:=false
	w.hook=func(line string)error{
		if strings.Contains(line,prefix){
			// Logger is invoked under broker mutex. Verify the original grant
			// and parallel decisions do not exist BEFORE the successful write.
			if _,ok:=b.grants[origin.scope];ok{t.Fatal("grant published before audit")}
			if len(origin.result)!=0||len(parallel.result)!=0{t.Fatal("decision published before audit")}
			for _,field:=range []string{fmt.Sprintf("id=%q",origin.req.ID),"publication=\"north\"","listener=\"127.0.0.1:1234\"","client=\"192.0.2.10\"","duration=\"5m0s\"",fmt.Sprintf("selected_at=%q",now.Format(time.RFC3339Nano)),fmt.Sprintf("expires_at=%q",hours.cutoff(now).Format(time.RFC3339Nano))}{
				if !strings.Contains(line,field){t.Fatalf("missing audit field %q in %q",field,line)}
			}
			seenConsent=true
		}
		return nil
	}
	if !b.resolve(origin.req.ID,true,5*time.Minute)||!seenConsent{t.Fatal("missing grant consent")}
	// Model the gateway closing the original connection after operator consent:
	// handle returns through cancel(), without ever calling reply() for origin.
	b.cancel(origin)
	take(t,origin,true)
	assertPending(t,other)
	d:=<-parallel.result;if !d.allow||d.why!="cached grant"{t.Fatal("parallel cached decision",d)}
	server,client:=net.Pipe();defer server.Close();defer client.Close()
	k:=testKey();done:=make(chan error,1)
	go func(){done<-b.reply(server,k,parallel,d)}()
	_ = client.SetReadDeadline(time.Now().Add(2*time.Second))
	resp,e:=approval.ReadResponse(client,k);if e!=nil||resp.Decision!="allow"||resp.ID!=parallel.req.ID{t.Fatal("parallel cached response",resp,e)}
	if e:=<-done;e!=nil{t.Fatal(e)}
	lines:=w.buf.String()
	consentAt:=strings.Index(lines,"grant consent id="+fmt.Sprintf("%q",origin.req.ID))
	parallelAt:=strings.Index(lines,"intent decision=allow reason=\"cached grant\" id="+fmt.Sprintf("%q",parallel.req.ID))
	if consentAt<0||parallelAt<=consentAt||strings.Contains(lines,"intent decision=allow reason=\"operator approved fixed"){
		t.Fatal("disconnected origin is not independently auditable",lines)
	}
	t.Log("disconnected origin: grant consent before parallel allow, effective work cutoff recorded PASS")

	// A separate broker holds an existing grant. Failure to log a NEW consent
	// must deny the extracted ticket and all pending, clear the old grant and pause.
	fw:=&auditHookWriter{};failed:=newBroker(4,workHours{},log.New(fw,"",0))
	failed.availableSet(true);failed.arm()
	submit:=func(n int,pub,remote string)*ticket{
		return failed.submit(sampleRequest(n,pub,"127.0.0.1:1234",remote),time.Now().Add(time.Minute))
	}
	old:=submit(10,"old","192.0.2.10:1000")
	if !failed.resolve(old.req.ID,true,5*time.Minute){t.Fatal("old grant")};take(t,old,true)
	p:=submit(11,"north","192.0.2.10:1111")
	q:=submit(12,"north","192.0.2.10:2222")
	r:=submit(13,"south","192.0.2.10:3333")
	fw.hook=func(line string)error{if strings.Contains(line,prefix){return errors.New("simulated grant-creation audit failure")};return nil}
	if failed.resolve(p.req.ID,true,5*time.Minute){t.Fatal("grant audit failure reported success")}
	take(t,p,false);take(t,q,false);take(t,r,false)
	armed,_,grants,queued,_:=failed.state()
	if armed||grants!=0||queued!=0{t.Fatal("grant audit failure retained authority")}
	retry:=submit(14,"old","192.0.2.10:4444");take(t,retry,false)
	t.Log("grant-creation audit failure: removed ticket and queue denied, existing grant cleared, paused PASS")
}

func TestFreshSessionGuard(t *testing.T){
	// Use real authenticated TCP, with injected independent session observations.
	// The UI never processes a WTS/timer event in these cases.
	for _,loss:=range []string{"disconnected session","locked desktop"}{
		t.Run(loss,func(t *testing.T){
			var connected,desktop atomic.Bool;connected.Store(true);desktop.Store(true)
			b:=newBroker(3,workHours{},nil)
			b.sessionReady=func()bool{return connected.Load()&&desktop.Load()}
			b.availableSet(true);if !b.arm(){t.Fatal("arm")}
			k:=testKey()
			l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
			s:=startListener(l,netip.MustParseAddr("127.0.0.1"),k,b);defer s.Close()
			c,e:=approval.NewClient(l.Addr().String(),k,3*time.Second,3);if e!=nil{t.Fatal(e)}
			call:=func(pub,remote string)<-chan error{
				ch:=make(chan error,1);go func(){_,e:=c.Authorize(context.Background(),pub,"127.0.0.1:4444",remote);ch<-e}();return ch
			}
			first:=call("north","192.0.2.10:1111");p:=waitPending(t,b)
			if !b.resolve(p.req.ID,true,5*time.Minute){t.Fatal("grant")}
			if e:=<-first;e!=nil{t.Fatal(e)}
			waiting:=call("south","192.0.2.10:3333");waitPending(t,b)
			if loss=="disconnected session"{connected.Store(false)}else{desktop.Store(false)}
			// No availableSet/refresh/tick between the simulated state loss and
			// the incoming same-scope request. Cached authority must be blocked.
			if e:=<-call("north","192.0.2.10:2222");!errors.Is(e,approval.ErrDenied){t.Fatal("stale UI allowed cached request",e)}
			if e:=<-waiting;!errors.Is(e,approval.ErrDenied){t.Fatal("session loss left pending request",e)}
			armed,available,grants,queued,_:=b.state()
			if armed||available||grants!=0||queued!=0{t.Fatal("session loss retained authority")}
			connected.Store(true);desktop.Store(true);b.availableSet(true) // later UI reconnect/unlock
			if e:=<-call("north","192.0.2.10:4444");!errors.Is(e,approval.ErrDenied){t.Fatal("reconnect restored grant/arm",e)}
		})
	}
	// A session may change DURING audit I/O after the initial response check.
	// Both an ordinary operator allow and a cached allow must then be revised
	// to signed deny, without waiting for a UI notification.
	for _,cached:=range []bool{false,true}{
		t.Run(fmt.Sprintf("session loss during intent cached=%t",cached),func(t *testing.T){
			var ready,breakOnIntent atomic.Bool;ready.Store(true)
			w:=&auditHookWriter{hook:func(line string)error{
				if breakOnIntent.Load()&&strings.Contains(line,"intent decision=allow"){ready.Store(false)}
				return nil
			}}
			b:=newBroker(3,workHours{},log.New(w,"",0));b.sessionReady=ready.Load
			b.availableSet(true);if !b.arm(){t.Fatal("arm")}
			k:=testKey();l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
			s:=startListener(l,netip.MustParseAddr("127.0.0.1"),k,b);defer s.Close()
			c,e:=approval.NewClient(l.Addr().String(),k,3*time.Second,2);if e!=nil{t.Fatal(e)}
			call:=func(remote string)<-chan error{
				ch:=make(chan error,1);go func(){_,e:=c.Authorize(context.Background(),"north","127.0.0.1:4444",remote);ch<-e}();return ch
			}
			var result <-chan error
			if cached{
				first:=call("192.0.2.10:1111");p:=waitPending(t,b)
				b.resolve(p.req.ID,true,5*time.Minute);if e:=<-first;e!=nil{t.Fatal(e)}
				b.state() // synchronize completion of delivery logging
				breakOnIntent.Store(true);result=call("192.0.2.10:2222")
			}else{
				result=call("192.0.2.10:1111");p:=waitPending(t,b)
				breakOnIntent.Store(true);b.resolve(p.req.ID,true,0)
			}
			if e:=<-result;!errors.Is(e,approval.ErrDenied){t.Fatal("session changed during audit but allow escaped",e)}
			armed,available,grants,queued,_:=b.state()
			if armed||available||grants!=0||queued!=0{t.Fatal("late session loss retained authority")}
			lines:=w.buf.String()
			if !strings.Contains(lines,"intent revised decision=deny reason=\"session unavailable\"")||!strings.Contains(lines,"delivery decision=deny reason=\"session unavailable\""){t.Fatal("late deny not auditable",lines)}
		})
	}
	t.Log("fresh cached/regular guard, no UI event, audit-window session loss, deny/revoke/pause PASS")
}
