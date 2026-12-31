//go:build windows

package main

import (
	"runtime"
	"testing"
	"time"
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
