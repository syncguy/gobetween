package test

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/manager"
	"github.com/yyyar/gobetween/metrics"
	"github.com/yyyar/gobetween/server/modules/approval"
	"github.com/yyyar/gobetween/utils/codec"
)

func TestApprovalRuntime(t *testing.T) {
	const env="GOBETWEEN_ASK_FIXTURE"
	if fixture:=os.Getenv(env);fixture!="" {
		parts:=strings.Split(fixture,":")
		if len(parts)!=2 { t.Fatal("invalid fixture") }
		runApprovalRuntime(t,parts[0],parts[1])
		return
	}
	exe,err:=os.Executable();if err!=nil {t.Fatal(err)}
	for _,mode:=range []string{"strict","legacy"} {
	for _,format:=range []string{"toml","json"} {
		t.Run(mode+"/"+format,func(t *testing.T){
			ctx,cancel:=context.WithTimeout(context.Background(),45*time.Second);defer cancel()
			cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestApprovalRuntime$","-test.v")
			cmd.Env=append(os.Environ(),env+"="+format+":"+mode)
			out,err:=cmd.CombinedOutput()
			if err!=nil {t.Fatalf("fixture: %v\n%s",err,out)}
			t.Logf("%s",out)
		})
	}
	}
}

type approvalCall struct {
	conn net.Conn
	req approval.Request
	operator string
}

func runApprovalRuntime(t *testing.T,format,mode string) {
	t.Helper()
	reserve:=func(network,address string) string {
		if network=="udp" {
			l,e:=net.ListenPacket(network,address);if e!=nil {t.Fatal(e)}
			a:=l.LocalAddr().String();l.Close();return a
		}
		l,e:=net.Listen(network,address);if e!=nil {t.Fatal(e)}
		a:=l.Addr().String();l.Close();return a
	}
	backend,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil {t.Fatal(err)}
	defer backend.Close()
	var accepted atomic.Int32
	const greeting="ask-ok"
	go func(){
		for {
			conn,e:=backend.Accept();if e!=nil {return}
			accepted.Add(1)
			go func(c net.Conn){
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(20*time.Second))
				if _,e:=io.WriteString(c,greeting);e!=nil {return}
				_,_=io.Copy(c,c)
			}(conn)
		}
	}()
	udpBackend,err:=net.ListenPacket("udp","127.0.0.1:0");if err!=nil {t.Fatal(err)}
	defer udpBackend.Close()
	operator,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil {t.Fatal(err)}
	defer operator.Close()
	otherOperator,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil {t.Fatal(err)}
	defer otherOperator.Close()
	var key approval.Key;key[0]=71;key[31]=29
	otherKey:=key;otherKey[1]=43
	keyDir:=t.TempDir()
	keyPath:=filepath.Join(keyDir,"approval-key")
	otherPath:=filepath.Join(keyDir,"other-key")
	if err:=os.WriteFile(keyPath,[]byte(hex.EncodeToString(key[:])),0600);err!=nil {t.Fatal(err)}
	if err:=os.WriteFile(otherPath,[]byte(hex.EncodeToString(otherKey[:])),0600);err!=nil {t.Fatal(err)}
	calls:=make(chan approvalCall,16)
	startOperator:=func(listener net.Listener,label string,k approval.Key){
		go func(){
			for {
				conn,e:=listener.Accept();if e!=nil {return}
				_ = conn.SetDeadline(time.Now().Add(5*time.Second))
				req,e:=approval.ReadRequest(conn,k)
				if e!=nil {conn.Close();continue}
				select {case calls<-approvalCall{conn,req,label}: default: conn.Close()}
			}
		}()
	}
	startOperator(operator,"default",key)
	startOperator(otherOperator,"other",otherKey)
	askBind:=reserve("tcp","127.0.0.1:0")
	denyBind:=reserve("tcp","127.0.0.1:0")
	directBind:=reserve("tcp","[::1]:0")
	overrideBind:=reserve("tcp","127.0.0.1:0")
	udpBind:=reserve("udp","127.0.0.1:0")
	dynamicBind:=reserve("tcp","127.0.0.1:0")
	baddr:=backend.Addr().String()
	var data string
	switch format {
	case "toml":
		data=fmt.Sprintf("[defaults]\naccess_mode = %q\n[defaults.access]\ndefault = \"deny\"\nrules = [\"ask 127.0.0.1\", \"allow ::1\"]\n[defaults.approval]\naddress = %q\nsecret_file = %q\ntimeout = \"3s\"\nmax_pending = 1\n",mode,operator.Addr().String(),keyPath)
		block:=func(name,bind,local string,max int)string{
			s:=fmt.Sprintf("[servers.%s]\nbind=%q\nprotocol=\"tcp\"\nmax_connections=%d\n",name,bind,max)
			if local!="" {s+=fmt.Sprintf("[servers.%s.access]\ndefault=\"deny\"\nrules=[%q]\n",name,local+" 127.0.0.1")}
			return s+fmt.Sprintf("[servers.%s.discovery]\nkind=\"static\"\nstatic_list=[%q]\n",name,baddr)
		}
		data+=block("ask",askBind,"ask",1)+block("deny",denyBind,"deny",0)+block("direct",directBind,"",0)
		data+=block("other",overrideBind,"",0)+fmt.Sprintf("[servers.other.approval]\naddress=%q\nsecret_file=%q\n",otherOperator.Addr().String(),otherPath)
		data+=fmt.Sprintf("[servers.udp]\nbind=%q\nprotocol=\"udp\"\n[servers.udp.udp]\nmax_requests=1\n[servers.udp.discovery]\nkind=\"static\"\nstatic_list=[%q]\n",udpBind,udpBackend.LocalAddr().String())
	case "json":
		b:=func(bind,local string,max int,operatorOverride bool)string{
			s:=fmt.Sprintf("{\"bind\":%q,\"protocol\":\"tcp\",\"max_connections\":%d,",bind,max)
			if local!="" {s+=fmt.Sprintf("\"access\":{\"default\":\"deny\",\"rules\":[%q]},",local+" 127.0.0.1")}
			if operatorOverride {s+=fmt.Sprintf("\"approval\":{\"address\":%q,\"secret_file\":%q},",otherOperator.Addr().String(),otherPath)}
			return s+fmt.Sprintf("\"discovery\":{\"kind\":\"static\",\"static_list\":[%q]}}",baddr)
		}
		data=fmt.Sprintf("{\"defaults\":{\"access_mode\":%q,\"approval\":{\"address\":%q,\"secret_file\":%q,\"timeout\":\"3s\",\"max_pending\":1},\"access\":{\"default\":\"deny\",\"rules\":[\"ask 127.0.0.1\",\"allow ::1\"]}},\"servers\":{\"ask\":%s,\"deny\":%s,\"direct\":%s,\"other\":%s,\"udp\":{\"bind\":%q,\"protocol\":\"udp\",\"udp\":{\"max_requests\":1},\"discovery\":{\"kind\":\"static\",\"static_list\":[%q]}}}}",mode,operator.Addr().String(),keyPath,b(askBind,"ask",1,false),b(denyBind,"deny",0,false),b(directBind,"",0,false),b(overrideBind,"",0,true),udpBind,udpBackend.LocalAddr().String())
	default:t.Fatal("invalid fixture format")
	}
	var cfg config.Config
	if err:=codec.Decode(data,&cfg,format);err!=nil {t.Fatal(err)}
	metrics.Start(config.MetricsConfig{Enabled:true,Bind:"127.0.0.1:0"})
	manager.Initialize(cfg)

	dynCfg:=config.Server{Bind:dynamicBind,Protocol:"tcp",Discovery:&config.DiscoveryConfig{Kind:"static",StaticDiscoveryConfig:&config.StaticDiscoveryConfig{StaticList:[]string{baddr}}}}
	if err:=manager.Create("dynamic",dynCfg);err!=nil {t.Fatal(err)}
	legacyBind:=""
	if mode=="legacy" {
		legacyBind=reserve("tcp","127.0.0.1:0")
		local:=dynCfg;local.Bind=legacyBind
		local.Access=&config.AccessConfig{Default:"allow"}
		if err:=manager.Create("legacy-override",local);err!=nil {t.Fatal(err)}
	}
	invalid:=dynCfg
	invalid.AccessMode="legacy"
	if err:=manager.Create("invalid-override",invalid);err==nil {t.Fatal("API local override accepted")}
	invalid=dynCfg
	invalid.Approval=&config.ApprovalConfig{Address:otherOperator.Addr().String(),SecretFile:otherPath}
	if err:=manager.Create("invalid-operator",invalid);err==nil {t.Fatal("API operator override accepted")}
	invalid=cfg.Servers["udp"]
	invalid.Bind=reserve("udp","127.0.0.1:0")
	invalid.Access=&config.AccessConfig{Default:"deny",Rules:[]string{"ask 127.0.0.1"}}
	if err:=manager.Create("invalid-udp",invalid);err==nil {t.Fatal("API local UDP ask accepted")}
	deadline:=time.Now().Add(9*time.Second)
	ready:=map[string]bool{}
	for time.Now().Before(deadline) {
		fs,e:=prometheus.DefaultGatherer.Gather();if e!=nil {t.Fatal(e)}
		for _,f:=range fs {
			if f.GetName()!="gobetween_server_count"{continue}
			for _,m:=range f.GetMetric() {
				if m.GetGauge().GetValue()!=1 {continue}
				for _,l:=range m.GetLabel() {
					if l.GetName()=="server" {ready[l.GetValue()]=true}
				}
			}
		}
		if ready["ask"]&&ready["deny"]&&ready["direct"]&&ready["udp"]&&ready["dynamic"]&&ready["other"]&&(mode!="legacy"||ready["legacy-override"]) {break}
		time.Sleep(50*time.Millisecond)
	}
	if !(ready["ask"]&&ready["deny"]&&ready["direct"]&&ready["udp"]&&ready["dynamic"]&&ready["other"]&&(mode!="legacy"||ready["legacy-override"])) {t.Fatal("backends not ready",ready)}

	dial:=func(bind string)net.Conn{
		conn,e:=net.DialTimeout("tcp",bind,time.Second);if e!=nil {t.Fatal(e)}
		t.Cleanup(func(){conn.Close()});return conn
	}
	next:=func(publication string,conn net.Conn)approvalCall{
		select {
		case c:=<-calls:
			t.Cleanup(func(){c.conn.Close()})
			wantOperator:="default";if publication=="other"{wantOperator="other"}
			if c.operator!=wantOperator {t.Fatal("wrong operator",c.operator,wantOperator)}
			if c.req.Publication!=publication||c.req.Remote!=conn.LocalAddr().String()||c.req.Local!=conn.RemoteAddr().String()||c.req.RemainingMS<=0||c.req.RemainingMS>3000{t.Fatalf("wrong request %+v",c.req)}
			return c
		case <-time.After(2*time.Second):t.Fatal("missing request for",publication)
		}
		return approvalCall{}
	}
	noRequest:=func(){
		select {case c:=<-calls:c.conn.Close();t.Fatal("unexpected approval request",c.req.Publication)
		case <-time.After(80*time.Millisecond):}
	}
	respond:=func(c approvalCall,k approval.Key,id,decision string){
		if err:=approval.WriteResponse(c.conn,k,approval.Response{Version:1,ID:id,Decision:decision});err!=nil {t.Fatal(err)}
		c.conn.Close()
	}
	closed:=func(conn net.Conn){
		if err:=conn.SetReadDeadline(time.Now().Add(5*time.Second));err!=nil {t.Fatal(err)}
		var b [1]byte;n,e:=conn.Read(b[:])
		if n!=0||e==nil {t.Fatal("denied connection received data")}
		if nerr,ok:=e.(net.Error);ok&&nerr.Timeout() {t.Fatal("denied connection did not close")}
		conn.Close()
	}
	readExact:=func(conn net.Conn,want string){
		if err:=conn.SetReadDeadline(time.Now().Add(2*time.Second));err!=nil {t.Fatal(err)}
		b:=make([]byte,len(want));if _,e:=io.ReadFull(conn,b);e!=nil||string(b)!=want{t.Fatalf("greeting/payload: %q %v",b,e)}
		_ = conn.SetReadDeadline(time.Time{})
	}
	checkCount:=func(want int32){if got:=accepted.Load();got!=want{t.Fatalf("backend connections got %d want %d",got,want)}}

	// Local deny beats global ask; neither operator nor backend is contacted.
	closed(dial(denyBind));noRequest();checkCount(0)
	// Global ask AND local ask produce exactly one request. Client payload is retained.
	first:=dial(askBind);a:=next("ask",first)
	if _,e:=io.WriteString(first,"before-approval");e!=nil {t.Fatal(e)}
	_ = first.SetReadDeadline(time.Now().Add(80*time.Millisecond))
	buf:=make([]byte,1);n,e:=first.Read(buf)
	if ne,ok:=e.(net.Error);n!=0||!ok||!ne.Timeout(){t.Fatal("data or closure before approval",n,e)}
	_ = first.SetReadDeadline(time.Time{})
	checkCount(0)
	// Full pending pool rejects another request, but does not block direct allow.
	closed(dial(askBind));closed(dial(overrideBind));noRequest();checkCount(0)
	direct:=dial(directBind);readExact(direct,greeting);direct.Close();checkCount(1)
	respond(a,key,a.req.ID,"allow");readExact(first,greeting);readExact(first,"before-approval");checkCount(2)
	// Recheck active connection limit after a valid approval.
	over:=dial(askBind);b:=next("ask",over);respond(b,key,b.req.ID,"allow");closed(over);checkCount(2)
	first.Close()
	// The static publication overrides the default operator but shares the same pool.
	other:=dial(overrideBind);b=next("other",other);respond(b,otherKey,b.req.ID,"allow");readExact(other,greeting);other.Close();checkCount(3)

	// API-created server obeys the same global ask policy.
	replay:=dial(dynamicBind);c:=next("dynamic",replay)
	if c.req.ID==a.req.ID{t.Fatal("request ID reused")}
	respond(c,key,a.req.ID,"allow");closed(replay);checkCount(3)
	bad:=dial(dynamicBind);c=next("dynamic",bad);wrong:=key;wrong[0]^=1
	respond(c,wrong,c.req.ID,"allow");closed(bad);checkCount(3)
	rejected:=dial(dynamicBind);c=next("dynamic",rejected)
	respond(c,key,c.req.ID,"deny");closed(rejected);checkCount(3)
	timeout:=dial(dynamicBind);c=next("dynamic",timeout)
	closed(timeout);c.conn.Close();checkCount(3)
	ok:=dial(dynamicBind);c=next("dynamic",ok);respond(c,key,c.req.ID,"allow");readExact(ok,greeting);ok.Close();checkCount(4)
	// A global UDP ask matches but denies without trying the operator.
	u,e:=net.Dial("udp",udpBind);if e!=nil{t.Fatal(e)}
	if _,e=u.Write([]byte("udp"));e!=nil{t.Fatal(e)};u.Close()
	_ = udpBackend.SetReadDeadline(time.Now().Add(200*time.Millisecond))
	if n,_,e:=udpBackend.ReadFrom(make([]byte,32));n!=0||e==nil{t.Fatal("UDP ask reached backend")} else if ne,ok:=e.(net.Error);!ok||!ne.Timeout(){t.Fatal("UDP backend readiness error",e)}
	noRequest()
	// Server stop cancels a pending approval, even without an operator reply.
	stopping:=dial(dynamicBind);c=next("dynamic",stopping)
	stopped:=make(chan error,1);go func(){stopped<-manager.Delete("dynamic")}()
	select {case err:=<-stopped:if err!=nil{t.Fatal(err)}
	case <-time.After(3*time.Second):t.Fatal("manager Delete blocked")}
	closed(stopping)
	_ = c.conn.SetReadDeadline(time.Now().Add(time.Second));n,e=c.conn.Read(make([]byte,1))
	if n!=0||e==nil{t.Fatal("approval connection not cancelled")}
	if ne,ok:=e.(net.Error);ok&&ne.Timeout(){t.Fatal("approval connection timed out rather than cancelled")}
	c.conn.Close();checkCount(4)
	noRequest()
	// No administrator listener means an immediate closed client, never fail-open.
	operator.Close()
	closed(dial(askBind));checkCount(4)
	direct=dial(directBind);readExact(direct,greeting);direct.Close();checkCount(5)
	if mode=="legacy" {
		local:=dial(legacyBind);readExact(local,greeting);local.Close();checkCount(6)
	}
	t.Log("matrix runtime: deny/no backend, one ask, payload, pool isolation across operators, per-publication endpoint, active limit, replay, wrong MAC, refusal, timeout, UDP deny, dynamic create, stop, operator unavailable PASS")
}

