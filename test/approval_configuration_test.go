package test

import (
	"context"
	"encoding/hex"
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
)

func TestApprovalConfiguration(t *testing.T) {
	const env="GOBETWEEN_APPROVAL_CONFIG_FIXTURE"
	if mode:=os.Getenv(env);mode!="" {
		runApprovalConfiguration(t,mode)
		return
	}
	exe,err:=os.Executable();if err!=nil {t.Fatal(err)}
	for _,tc:=range []struct{mode,expected string}{
		{"local-only",""},{"local-access-only",""},{"strict-local-only",""},
		{"ambiguous","global ask with local access requires explicit defaults.access_mode"},
		{"missing","ask requires an approval endpoint for this publication"},
	} {
		t.Run(tc.mode,func(t *testing.T){
			ctx,cancel:=context.WithTimeout(context.Background(),20*time.Second);defer cancel()
			cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestApprovalConfiguration$","-test.v")
			cmd.Env=append(os.Environ(),env+"="+tc.mode)
			out,err:=cmd.CombinedOutput()
			if tc.expected==""&&err!=nil {t.Fatalf("fixture: %v\n%s",err,out)}
			if tc.expected!=""&&(err==nil||!strings.Contains(string(out),tc.expected)) {t.Fatalf("missing rejection %q: %v\n%s",tc.expected,err,out)}
			t.Logf("%s",out)
		})
	}
}

func runApprovalConfiguration(t *testing.T,mode string) {
	var key approval.Key;key[0]=19;key[31]=7
	keyFile:=filepath.Join(t.TempDir(),"key")
	if err:=os.WriteFile(keyFile,[]byte(hex.EncodeToString(key[:])),0600);err!=nil{t.Fatal(err)}
	backend,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil{t.Fatal(err)}
	defer backend.Close()
	var accepted atomic.Int32
	go func(){
		conn,e:=backend.Accept();if e!=nil{return}
		defer conn.Close()
		accepted.Add(1);_,_=io.WriteString(conn,"local-only")
	}()
	operator,err:=net.Listen("tcp","127.0.0.1:0");if err!=nil{t.Fatal(err)}
	defer operator.Close()
	reserve:=func()string{
		l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
		a:=l.Addr().String();l.Close();return a
	}
	bind:=reserve()
	acl:=&config.AccessConfig{Default:"deny",Rules:[]string{"ask 127.0.0.1"}}
	cfg:=config.Config{
		Defaults:config.ConnectionOptions{Access:acl},
		Servers:map[string]config.Server{
			"local":{
				ConnectionOptions:config.ConnectionOptions{Approval:&config.ApprovalConfig{Address:operator.Addr().String(),SecretFile:keyFile,Timeout:"3s"}},
				Bind:bind,Protocol:"tcp",
				Discovery:&config.DiscoveryConfig{Kind:"static",StaticDiscoveryConfig:&config.StaticDiscoveryConfig{StaticList:[]string{backend.Addr().String()}}},
			},
		},
	}
	s:=cfg.Servers["local"]
	switch mode {
	case "local-only":
	case "strict-local-only":cfg.Defaults.AccessMode="strict"
	case "local-access-only":cfg.Defaults.Access=nil;s.Access=acl
	case "ambiguous":s.Access=&config.AccessConfig{Default:"allow"}
	case "missing":s.Approval=nil
	default:t.Fatal("bad fixture")
	}
	cfg.Servers["local"]=s
	metrics.Start(config.MetricsConfig{Enabled:true,Bind:"127.0.0.1:0"})
	manager.Initialize(cfg)
	if mode=="missing"||mode=="ambiguous"{t.Fatal("configuration unexpectedly started")}
	ready:=false
	for d:=time.Now().Add(8*time.Second);time.Now().Before(d)&&!ready;{
		families,e:=prometheus.DefaultGatherer.Gather();if e!=nil{t.Fatal(e)}
		for _,f:=range families {
			if f.GetName()=="gobetween_server_count" {
				for _,m:=range f.GetMetric(){if m.GetGauge().GetValue()==1{ready=true}}
			}
		}
		if !ready{time.Sleep(50*time.Millisecond)}
	}
	if !ready{t.Fatal("backend not ready")}
	// A new API publication with an inherited ASK cannot silently bypass its
	// missing default endpoint. Existing no-ASK configurations are not changed.
	if cfg.Defaults.Access!=nil {
		dyn:=s;dyn.Bind=reserve();dyn.Approval=nil;dyn.Access=nil
		if e:=manager.Create("dynamic-missing",dyn);e==nil{t.Fatal("missing approval accepted for dynamic server")}
	}
	client,err:=net.DialTimeout("tcp",bind,time.Second);if err!=nil{t.Fatal(err)}
	defer client.Close()
	if err:=operator.(*net.TCPListener).SetDeadline(time.Now().Add(3*time.Second));err!=nil{t.Fatal(err)}
	conn,err:=operator.Accept();if err!=nil{t.Fatal(err)}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3*time.Second))
	req,err:=approval.ReadRequest(conn,key);if err!=nil{t.Fatal(err)}
	if req.Publication!="local"||accepted.Load()!=0{t.Fatal("wrong route or premature backend")}
	if err:=approval.WriteResponse(conn,key,approval.Response{Version:1,ID:req.ID,Decision:"allow"});err!=nil{t.Fatal(err)}
	_ = client.SetReadDeadline(time.Now().Add(2*time.Second))
	buf:=make([]byte,len("local-only"))
	if _,err:=io.ReadFull(client,buf);err!=nil||string(buf)!="local-only"||accepted.Load()!=1{t.Fatal("local operator failed",err)}
	t.Log("local-only endpoint with no defaults.approval PASS")
}
