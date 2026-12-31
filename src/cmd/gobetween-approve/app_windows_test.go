//go:build windows

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"
)

func TestNativeWindowControls(t *testing.T) {
	runtime.LockOSThread();defer runtime.UnlockOSThread()
	b:=newBroker(3,workHours{},nil)
	b.availableSet(true)
	a:=&application{b:b,gateway:"127.0.0.1",testMode:true}
	if err:=a.initWindow();err!=nil {t.Fatal(err)}
	defer func(){if a.hwnd!=0 {destroyWindow.Call(a.hwnd)};currentApp=nil}()
	if len(a.buttons)!=11 || a.details==0 || a.countdown==0 || a.status==0 {t.Fatal("native controls missing")}
	// Invoke the actual window message handler using its real HWND. The test
	// creates a hidden window; desktop/tray and real WTS lock need physical test.
	sendMessage.Call(a.hwnd,wmCommand,idArm,0)
	armed,_,_,_,_:=b.state();if !armed{t.Fatal("arm control")}
	first:=b.submit(sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:123"),time.Now().Add(30*time.Second))
	second:=b.submit(sampleRequest(2,"south","127.0.0.1:1235","192.0.2.10:124"),time.Now().Add(30*time.Second))
	a.tick()
	if a.shown!=first{t.Fatal("wrong displayed request")}
	sendMessage.Call(a.hwnd,wmCommand,idDeny,0);take(t,first,false)
	// A second click on the old control must not affect the next queued request.
	sendMessage.Call(a.hwnd,wmCommand,idOnce,0);assertPending(t,second)
	sendMessage.Call(a.hwnd,wmCommand,idNext,0)
	if a.shown!=second{t.Fatal("next did not load")}
	sendMessage.Call(a.hwnd,wmCommand,id5,0);take(t,second,true)
	_,_,grants,_,_:=b.state();if grants!=1{t.Fatal("timed control")}
	if a.shown!=nil || !time.Now().Before(a.revealAfter) {t.Fatal("idle prompt was not retired with cooldown")}
	sendMessage.Call(a.hwnd,wmCommand,idRevoke,0)
	_,_,grants,_,_ = b.state();if grants!=0{t.Fatal("revoke control")}
	sendMessage.Call(a.hwnd,wmCommand,idNext,0)
	third:=b.submit(sampleRequest(3,"south","127.0.0.1:1235","192.0.2.10:125"),time.Now().Add(30*time.Second))
	a.tick()
	if a.shown!=nil{t.Fatal("new request displayed during double-click cooldown")}
	sendMessage.Call(a.hwnd,wmCommand,idOnce,0);assertPending(t,third)
	a.revealAfter=time.Now().Add(-time.Second);a.tick()
	if a.shown!=third{t.Fatal("fresh request did not automatically appear after idle cooldown")}
	// Simulate the documented WTS notification; does not claim actual session-lock
	// registration or delivery was demonstrated on a physical NT 6.1 workstation.
	sendMessage.Call(a.hwnd,wmWtsSessionChange,7,0)
	take(t,third,false)
	armed,available,grants,_,_:=b.state();if armed||available||grants!=0{t.Fatal("lock did not disarm")}
	t.Log("native hidden window, controls, stale click, explicit next, timed grant, revoke and simulated lock PASS")
}

type failedStartupAudit struct{}
func (failedStartupAudit) Write([]byte)(int,error){return 0,errors.New("simulated disk failure")}

func TestStartupReadiness(t *testing.T){
	// Readiness states are injected here; real WTS registration/lock and
	// interactive startup must still be tested on the physical workstation.
	for _,c:=range []struct{
		name string
		hasListener,listenerOK,done,registered,desktop,locked,offHours,auditFails,want,sessionUnavailable bool
	}{
		{"ready",true,true,false,true,true,false,false,false,true,false},
		{"no listener",false,true,false,true,true,false,false,false,false,false},
		{"listener unavailable",true,false,false,true,true,false,false,false,false,false},
		{"listener stopped",true,true,true,true,true,false,false,false,false,false},
		{"no WTS",true,true,false,false,true,false,false,false,false,false},
		{"nondefault desktop",true,true,false,true,false,false,false,false,false,false},
		{"locked",true,true,false,true,true,true,false,false,false,false},
		{"outside schedule",true,true,false,true,true,false,true,false,false,false},
		{"audit fails",true,true,false,true,true,false,false,true,false,false},
		{"disconnected session",true,true,false,true,true,false,false,false,false,true},
		{"unknown WTS state",true,true,false,true,true,false,false,false,false,true},
	}{
		t.Run(c.name,func(t *testing.T){
			var hours workHours
			if c.offHours{hours=workHours{start:9*60,end:17*60,enabled:true}}
			var logger *log.Logger
			if c.auditFails{logger=log.New(failedStartupAudit{},"",0)}
			b:=newBroker(3,hours,logger)
			b.now=func()time.Time{return time.Date(2026,1,5,8,0,0,0,time.UTC)}
			b.sessionReady=func()bool{return !c.sessionUnavailable&&c.desktop}
			a:=&application{b:b,listenerOK:c.listenerOK,registered:c.registered,locked:c.locked,desktopCheck:func()bool{return c.desktop},sessionCheck:func()bool{return !c.sessionUnavailable}}
			if c.hasListener{
				a.listener=&listener{done:make(chan struct{})}
				if c.done{close(a.listener.done)}
			}
			if got:=a.armAtStartup();got!=c.want{t.Fatalf("startup armed=%t want=%t",got,c.want)}
			armed,_,grants,queued,_:=b.state()
			if armed!=c.want||grants!=0||queued!=0{t.Fatal("unexpected startup authority")}
			if c.want{
				p:=b.submit(sampleRequest(101,"north","127.0.0.1:1234","192.0.2.10:123"),b.now().Add(time.Minute))
				b.resolve(p.req.ID,true,5*time.Minute);take(t,p,true)
				a.locked=true;a.refreshAvailability()
				a.locked=false;a.refreshAvailability()
				armed,available,grants,_,_:=b.state()
				if armed||!available||grants!=0{t.Fatal("unlock restored authority automatically")}
				if !b.arm(){t.Fatal("manual rearm unavailable")}
			}
		})
	}
}

func TestExitConfirmation(t *testing.T){
	runtime.LockOSThread();defer runtime.UnlockOSThread()
	if exitPromptStyle&0x000f!=0x0004||exitPromptStyle&0x0f00!=0x0100{t.Fatal("exit must use Yes/No and default No")}
	makeWindow:=func()(*application,*ticket){
		b:=newBroker(3,workHours{},nil);b.availableSet(true);b.arm()
		p:=b.submit(sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:123"),time.Now().Add(time.Minute))
		b.resolve(p.req.ID,true,5*time.Minute);take(t,p,true)
		q:=b.submit(sampleRequest(2,"south","127.0.0.1:1234","192.0.2.10:123"),time.Now().Add(time.Minute))
		a:=&application{b:b,testMode:true}
		if e:=a.initWindow();e!=nil{t.Fatal(e)}
		return a,q
	}
	a,p:=makeWindow()
	defer func(){if a.hwnd!=0{destroyWindow.Call(a.hwnd)};currentApp=nil}()
	asked:=0
	a.exitQuestion=func(hwnd uintptr)bool{
		if hwnd!=a.hwnd{t.Fatal("exit prompt not owned by app")}
		asked++
		a.command(idExit) // reentrant exit must not create another modal dialog
		return false
	}
	sendMessage.Call(a.hwnd,wmCommand,idExit,0)
	armed,available,grants,queued,_:=a.b.state()
	if asked!=1||!armed||!available||grants!=1||queued!=1||a.hwnd==0{t.Fatal("No changed app state")}
	assertPending(t,p)
	a.exitQuestion=func(uintptr)bool{asked++;return true}
	sendMessage.Call(a.hwnd,wmCommand,idExit,0)
	take(t,p,false)
	armed,available,grants,queued,_=a.b.state()
	if asked!=2||armed||available||grants!=0||queued!=0||a.hwnd!=0{t.Fatal("Yes did not exit fail closed")}

	// Shutdown/logoff must not show a confirmation or block the OS.
	a,p=makeWindow()
	a.exitQuestion=func(uintptr)bool{t.Fatal("OS shutdown invoked exit dialog");return false}
	r,_,_:=sendMessage.Call(a.hwnd,wmQueryEndSession,0,0)
	if r!=1{t.Fatal("shutdown blocked")}
	take(t,p,false)
	sendMessage.Call(a.hwnd,wmEndSession,1,0)
	if a.hwnd!=0{t.Fatal("session end did not close window")}
}

func TestNativeSingleInstanceActivation(t *testing.T){
	if marker:=os.Getenv("GOBETWEEN_APPROVE_DUPLICATE_TEST");marker!=""{
		if e:=os.WriteFile(marker,[]byte("ready"),0600);e!=nil{t.Fatal(e)}
		// Same entry point used by the real executable. The missing configuration
		// must never be read by a secondary instance.
		if e:=run(filepath.Join(filepath.Dir(marker),"does-not-exist.json"),false);e!=nil{t.Fatal(e)}
		return
	}
	runtime.LockOSThread();defer runtime.UnlockOSThread()
	h,already,err:=claimInstance()
	if err!=nil||already||h==0{t.Fatal("first native mutex",already,err)}
	defer func(){if h!=0{closeHandle.Call(h)}}()
	// An unrelated check-config invocation must bypass the mutex altogether.
	dir:=t.TempDir()
	if e:=run(filepath.Join(dir,"missing-config.json"),true);e==nil||!strings.Contains(e.Error(),"cannot open config"){t.Fatal("check-config did not bypass mutex",e)}
	start:=time.Now()
	if h2,activated,e:=claimInstance();e==nil||activated||h2!=0{t.Fatal("missing original window did not fail closed",h2,activated,e)}
	if elapsed:=time.Since(start);elapsed<instanceTimeout||elapsed>instanceTimeout+3*time.Second{t.Fatal("unbounded startup wait",elapsed)}

	marker:=filepath.Join(dir,"child-ready")
	ctx,cancel:=context.WithTimeout(context.Background(),12*time.Second);defer cancel()
	exe,e:=os.Executable();if e!=nil{t.Fatal(e)}
	cmd:=exec.CommandContext(ctx,exe,"-test.run=^TestNativeSingleInstanceActivation$","-test.v")
	cmd.Env=append(os.Environ(),"GOBETWEEN_APPROVE_DUPLICATE_TEST="+marker)
	var out bytes.Buffer;cmd.Stdout=&out;cmd.Stderr=&out
	if e:=cmd.Start();e!=nil{t.Fatal(e)}
	child:=make(chan error,1);go func(){child<-cmd.Wait()}()
	deadline:=time.Now().Add(5*time.Second)
	for {
		if _,e:=os.Stat(marker);e==nil{break}
		if !time.Now().Before(deadline){t.Fatal("child startup timed out")}
		time.Sleep(10*time.Millisecond)
	}
	// The named mutex already exists, but the first window deliberately does
	// not yet exist: the secondary must retry until it can post Show.
	time.Sleep(120*time.Millisecond)
	b:=newBroker(3,workHours{},nil);b.availableSet(true);b.arm()
	p:=b.submit(sampleRequest(1,"north","127.0.0.1:1234","192.0.2.10:123"),time.Now().Add(time.Minute))
	b.resolve(p.req.ID,true,5*time.Minute);take(t,p,true)
	q:=b.submit(sampleRequest(2,"south","127.0.0.1:1234","192.0.2.10:123"),time.Now().Add(time.Minute))
	msgID,e:=activationID();if e!=nil{t.Fatal(e)}
	a:=&application{b:b,testMode:true,activationMessage:msgID}
	if e:=a.initWindow();e!=nil{t.Fatal(e)}
	defer func(){if a.hwnd!=0{destroyWindow.Call(a.hwnd)};currentApp=nil}()
	peek:=user32.NewProc("PeekMessageW")
	var childDone bool
	deadline=time.Now().Add(5*time.Second)
	for time.Now().Before(deadline){
		var msg winMessage
		for {
			r,_,_:=peek.Call(uintptr(unsafe.Pointer(&msg)),0,0,0,1)
			if r==0{break}
			if msg.message!=0x0012{translateMessage.Call(uintptr(unsafe.Pointer(&msg)));dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))}
		}
		if !childDone{select{case e:=<-child:if e!=nil{t.Fatalf("secondary process: %v\n%s",e,out.String())};childDone=true;default:}}
		if childDone&&a.activationCount==1{break}
		time.Sleep(10*time.Millisecond)
	}
	if !childDone||a.activationCount!=1{t.Fatalf("native activation childDone=%t messageCount=%d",childDone,a.activationCount)}
	// Even an injected message payload resembling an approval command is ignored.
	sendMessage.Call(a.hwnd,uintptr(msgID),idOnce,idArm)
	armed,available,grants,queued,_:=b.state()
	if a.activationCount!=2||!armed||!available||grants!=1||queued!=1{t.Fatal("activation changed access state")}
	assertPending(t,q)
	// CI builds the real GUI executable before this test. Exercise the actual
	// flags and a duplicate launch while this native mutex/window are live.
	if binary:=os.Getenv("APPROVE_LAB_EXE");binary!=""{
		actualCtx,stop:=context.WithTimeout(context.Background(),12*time.Second);defer stop()
		out,e:=exec.CommandContext(actualCtx,binary,"--version").CombinedOutput()
		if e!=nil||!strings.Contains(string(out),"Gobetween Approve v1.2"){t.Fatalf("packaged --version with mutex: %v %q",e,out)}
		missing:=filepath.Join(dir,"does-not-exist.json")
		out,e=exec.CommandContext(actualCtx,binary,"--check-config","--config",missing).CombinedOutput()
		var exitErr *exec.ExitError
		if !errors.As(e,&exitErr)||exitErr.ExitCode()!=1||!strings.Contains(string(out),"cannot open config"){t.Fatalf("packaged check-config did not bypass mutex: %v %q",e,out)}
		actual:=exec.CommandContext(actualCtx,binary,"--config",missing)
		var actualOut bytes.Buffer;actual.Stdout=&actualOut;actual.Stderr=&actualOut
		if e:=actual.Start();e!=nil{t.Fatal(e)}
		actualDone:=make(chan error,1);go func(){actualDone<-actual.Wait()}()
		done:=false;deadline:=time.Now().Add(5*time.Second)
		for time.Now().Before(deadline){
			var msg winMessage
			for {
				r,_,_:=peek.Call(uintptr(unsafe.Pointer(&msg)),0,0,0,1)
				if r==0{break}
				if msg.message!=0x0012{translateMessage.Call(uintptr(unsafe.Pointer(&msg)));dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))}
			}
			if !done{select{case e:=<-actualDone:if e!=nil{t.Fatalf("packaged duplicate process: %v %q",e,actualOut.String())};done=true;default:}}
			if done&&a.activationCount==3{break};time.Sleep(10*time.Millisecond)
		}
		if !done||a.activationCount!=3{t.Fatal("packaged duplicate did not activate original",done,a.activationCount)}
		armed,available,grants,queued,_=b.state()
		if !armed||!available||grants!=1||queued!=1{t.Fatal("packaged activation changed access state")}
		assertPending(t,q)
		t.Log("packaged EXE: duplicate activation and --version/--check-config bypass PASS")
	}
	destroyWindow.Call(a.hwnd);take(t,q,false)
	closeHandle.Call(h);h=0
	h,already,err=claimInstance()
	if err!=nil||already||h==0{t.Fatal("mutex not released after exit",already,err)}
	t.Log("native two-process activation, missing-window timeout, startup race, check-config bypass and mutex release PASS")
}

func TestOccupiedPortMessage(t *testing.T){
	l,e:=net.Listen("tcp","127.0.0.1:0");if e!=nil{t.Fatal(e)}
	defer l.Close()
	// Verify the runner really rejects a second independent listener before
	// invoking the interactive program entry point.
	probe,e:=net.Listen("tcp",l.Addr().String());if e==nil{probe.Close();t.Fatal("runner allowed second bind")}
	dir:=t.TempDir()
	if e:=os.WriteFile(filepath.Join(dir,"key.hex"),[]byte(fmt.Sprintf("%064x",12345)),0600);e!=nil{t.Fatal(e)}
	cfg:=fmt.Sprintf("{\"listen\":%q,\"gateway_ip\":\"127.0.0.1\",\"secret_file\":\"key.hex\",\"log_file\":\"audit.log\"}",l.Addr().String())
	path:=filepath.Join(dir,"approve.json")
	if e:=os.WriteFile(path,[]byte(cfg),0600);e!=nil{t.Fatal(e)}
	if e:=run(path,false);e==nil||!strings.Contains(e.Error(),"занят другим процессом"){t.Fatal("localized occupied port error missing",e)}
	h,already,e:=claimInstance()
	if e!=nil||already||h==0{t.Fatal("startup failure leaked mutex",already,e)}
	closeHandle.Call(h)
}


func TestWTSStateGuard(t *testing.T){
	// WTS_CONNECTSTATE_CLASS values 0..9 and unknown enum. A native buffer has
	// exactly four bytes, and every returned nonnil buffer must be freed.
	for _,state:=range []uint32{0,1,2,3,4,5,6,7,8,9,0xffffffff}{
		freed:=0
		ptr:=unsafe.Pointer(&state)
		got:=queryActiveSession(func(buf *unsafe.Pointer,size *uint32)bool{*buf=ptr;*size=4;return true},
			func(p unsafe.Pointer){if p!=ptr{t.Fatal("wrong WTS free pointer")};freed++})
		if got!=(state==0)||freed!=1{t.Fatal("WTS enum/free",state,got,freed)}
	}
	for _,c:=range []struct{name string;ok,withBuffer,unaligned bool;size uint32}{
		{"API failure with allocation",false,true,false,4},
		{"API failure no allocation",false,false,false,0},
		{"missing buffer",true,false,false,4},
		{"truncated buffer",true,true,false,2},
		{"wrong enum size",true,true,false,8},
		{"unaligned buffer",true,true,true,4},
	}{
		t.Run(c.name,func(t *testing.T){
			var aligned [2]uint32
			ptr:=unsafe.Pointer(&aligned[0])
			if c.unaligned{ptr=unsafe.Add(ptr,1)}
			if !c.withBuffer{ptr=nil}
			freed:=0
			got:=queryActiveSession(func(buf *unsafe.Pointer,size *uint32)bool{*buf=ptr;*size=c.size;return c.ok},
				func(p unsafe.Pointer){if p!=ptr{t.Fatal("wrong WTS free pointer")};freed++})
			want:=0;if ptr!=nil{want=1}
			if got||freed!=want{t.Fatal("malformed WTS result accepted or not freed",got,freed)}
		})
	}
	// Verify actual dynamic calls can be resolved on the CI Windows runner.
	// It need not be an active interactive session, so do not claim real
	// NT6.1 WTS/lock/disconnect behavior from this observation.
	if wtsQuerySession.Find()!=nil||wtsFreeMemory.Find()!=nil{t.Fatal("native WTS APIs missing on Windows runner")}
	t.Logf("native WTSConnectState query called; runner WTSActive=%t (not physical NT6.1)",wtsSessionActive())
}
