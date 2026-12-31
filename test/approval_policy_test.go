package test

import (
	"bytes"
	"encoding/binary"
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/yyyar/gobetween/config"
	"github.com/yyyar/gobetween/server/modules/access"
	"github.com/yyyar/gobetween/server/modules/approval"
)

func TestStrictAccessMatrix(t *testing.T) {
	ip:=net.ParseIP("192.0.2.10")
	values:=[]struct{name string; decision access.Decision}{{"allow",access.Allow},{"ask",access.Ask},{"deny",access.Deny}}
	for _,g:=range values {
		for _,l:=range values {
			t.Run(g.name+"/"+l.name,func(t *testing.T){
				p,err:=access.NewPolicy(&config.AccessConfig{Default:"deny",Rules:[]string{g.name+" 192.0.2.10"}},
					&config.AccessConfig{Default:"deny",Rules:[]string{l.name+" 192.0.2.10"}},false)
				if err!=nil {t.Fatal(err)}
				want:=g.decision;if l.decision>want {want=l.decision}
				if got:=p.Decide(&ip);got!=want {t.Fatalf("got %v want %v",got,want)}
			})
		}
	}
	p,err:=access.NewPolicy(&config.AccessConfig{Default:"deny",Rules:[]string{"ask 192.0.2.0/24","allow 192.0.2.10"}},nil,false)
	if err!=nil || p.Decide(&ip)!=access.Ask {t.Fatal("first match or neutral local failed",err)}
	other:=net.ParseIP("198.51.100.1")
	if p.Decide(&other)!=access.Deny {t.Fatal("unmatched global IP not denied")}
	if _,err:=access.NewPolicy(&config.AccessConfig{Default:"allow"},nil,false);err==nil {t.Fatal("accepted global allow default")}
	if _,err:=access.NewPolicy(&config.AccessConfig{Default:"ask"},nil,false);err==nil {t.Fatal("accepted ask default")}
	if _,err:=access.NewPolicy(&config.AccessConfig{Default:"deny"},&config.AccessConfig{Default:"allow",Rules:[]string{"ask 192.0.2.10"}},true);err==nil {t.Fatal("accepted local UDP ask")}
	if _,err:=access.NewPolicy(&config.AccessConfig{Default:"deny",Rules:[]string{"accept 192.0.2.10"}},nil,false);err==nil {t.Fatal("accepted unknown action")}
	if _,err:=access.NewPolicy(&config.AccessConfig{Default:"deny",Rules:[]string{"ask not-an-address"}},nil,false);err==nil {t.Fatal("accepted invalid IP")}
	if _,err:=access.NewAccess(&config.AccessConfig{Default:"deny",Rules:[]string{"ask 192.0.2.10"}});err==nil {t.Fatal("legacy syntax accepted ask")}
}

func TestApprovalWire(t *testing.T) {
	var key,wrong approval.Key;key[0]=1;wrong[0]=2
	req:=approval.Request{Version:1,ID:"0123456789abcdef0123456789abcdef",Publication:"example",Local:"127.0.0.1:1",Remote:"127.0.0.1:2",RemainingMS:1000}
	resp:=approval.Response{Version:1,ID:req.ID,Decision:"allow"}
	var b bytes.Buffer
	if err:=approval.WriteRequest(&b,key,req);err!=nil {t.Fatal(err)}
	wire:=append([]byte(nil),b.Bytes()...)
	got,err:=approval.ReadRequest(&b,key);if err!=nil||got!=req {t.Fatal(got,err)}
	if _,err:=approval.ReadRequest(bytes.NewReader(wire),wrong);err==nil {t.Fatal("wrong secret accepted")}
	if _,err:=approval.ReadResponse(bytes.NewReader(wire),key);err==nil {t.Fatal("request reflected as response")}
	corrupt:=append([]byte(nil),wire...);corrupt[len(corrupt)-7]^=1
	if _,err:=approval.ReadRequest(bytes.NewReader(corrupt),key);err==nil {t.Fatal("corrupted frame accepted")}
	if _,err:=approval.ReadRequest(bytes.NewReader(wire[:len(wire)-1]),key);err==nil {t.Fatal("truncated frame accepted")}
	var huge [4]byte;binary.BigEndian.PutUint32(huge[:],5000)
	if _,err:=approval.ReadRequest(bytes.NewReader(huge[:]),key);err==nil {t.Fatal("oversize accepted")}
	b.Reset();if err:=approval.WriteResponse(&b,key,resp);err!=nil {t.Fatal(err)}
	gotResp,err:=approval.ReadResponse(&b,key);if err!=nil||gotResp!=resp {t.Fatal(gotResp,err)}
	resp.Decision="anything";if err:=approval.WriteResponse(&b,key,resp);err==nil {t.Fatal("invalid decision accepted")}
	req.ID="short";if err:=approval.WriteRequest(&b,key,req);err==nil {t.Fatal("invalid request ID accepted")}
	path:=filepath.Join(t.TempDir(),"secret")
	if err:=os.WriteFile(path,bytes.Repeat([]byte{'0'},64),0600);err!=nil {t.Fatal(err)}
	if _,err:=approval.ReadKey(path);err==nil {t.Fatal("zero key accepted")}
	if _,err:=approval.ReadKey(path+".missing");err==nil {t.Fatal("missing key accepted")}
}

func TestLegacyAskPolicy(t *testing.T) {
	ip:=net.ParseIP("192.0.2.10")
	other:=net.ParseIP("198.51.100.1")
	cfg:=&config.AccessConfig{Rules:[]string{"ask 192.0.2.10","deny 192.0.2.10"}}
	p,err:=access.NewLegacyPolicy(cfg,false)
	if err!=nil||p.Decide(&ip)!=access.Ask||p.Decide(&other)!=access.Allow { t.Fatal("legacy ASK or default semantics",err) }
	if cfg.Default!="" { t.Fatal("compiling legacy policy mutated input") }
	if _,err:=access.NewLegacyPolicy(cfg,true);err==nil {t.Fatal("local UDP ASK accepted")}
}
