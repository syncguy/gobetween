//go:build windows

package main

import (
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

var revision="development"

// Resolve dynamically loaded system libraries by absolute Windows directory,
// not the executable/current directory search path. kernel32 is a KnownDLL.
func systemDLL(name string)*syscall.LazyDLL {
	proc:=syscall.NewLazyDLL("kernel32.dll").NewProc("GetSystemDirectoryW")
	var path [32768]uint16
	n,_,err:=proc.Call(uintptr(unsafe.Pointer(&path[0])),uintptr(len(path)))
	if n==0 || n>=uintptr(len(path)){panic(fmt.Sprintf("GetSystemDirectoryW: %v",err))}
	return syscall.NewLazyDLL(filepath.Join(syscall.UTF16ToString(path[:n]),name))
}

var (
	user32=systemDLL("user32.dll")
	kernel32=syscall.NewLazyDLL("kernel32.dll")
	gdi32=systemDLL("gdi32.dll")
	shell32=systemDLL("shell32.dll")
	wtsapi32=systemDLL("wtsapi32.dll")

	registerClass=user32.NewProc("RegisterClassExW")
	createWindow=user32.NewProc("CreateWindowExW")
	defWindowProc=user32.NewProc("DefWindowProcW")
	destroyWindow=user32.NewProc("DestroyWindow")
	showWindow=user32.NewProc("ShowWindow")
	setForeground=user32.NewProc("SetForegroundWindow")
	flashWindow=user32.NewProc("FlashWindow")
	setWindowText=user32.NewProc("SetWindowTextW")
	enableWindow=user32.NewProc("EnableWindow")
	getMessage=user32.NewProc("GetMessageW")
	translateMessage=user32.NewProc("TranslateMessage")
	dispatchMessage=user32.NewProc("DispatchMessageW")
	sendMessage=user32.NewProc("SendMessageW")
	postMessage=user32.NewProc("PostMessageW")
	postQuit=user32.NewProc("PostQuitMessage")
	setTimer=user32.NewProc("SetTimer")
	killTimer=user32.NewProc("KillTimer")
	loadIcon=user32.NewProc("LoadIconW")
	loadCursor=user32.NewProc("LoadCursorW")
	messageBox=user32.NewProc("MessageBoxW")
	getModule=kernel32.NewProc("GetModuleHandleW")
	getCurrentThread=kernel32.NewProc("GetCurrentThreadId")
	getStockObject=gdi32.NewProc("GetStockObject")
	shellNotifyIcon=shell32.NewProc("Shell_NotifyIconW")
	createPopupMenu=user32.NewProc("CreatePopupMenu")
	appendMenu=user32.NewProc("AppendMenuW")
	trackPopupMenu=user32.NewProc("TrackPopupMenu")
	destroyMenu=user32.NewProc("DestroyMenu")
	getCursorPos=user32.NewProc("GetCursorPos")
	getDoubleClickTime=user32.NewProc("GetDoubleClickTime")
	openInputDesktop=user32.NewProc("OpenInputDesktop")
	closeDesktop=user32.NewProc("CloseDesktop")
	getThreadDesktop=user32.NewProc("GetThreadDesktop")
	getUserObjectInfo=user32.NewProc("GetUserObjectInformationW")
	wtsRegister=wtsapi32.NewProc("WTSRegisterSessionNotification")
	wtsUnregister=wtsapi32.NewProc("WTSUnRegisterSessionNotification")
	wtsQuerySession=wtsapi32.NewProc("WTSQuerySessionInformationW")
	wtsFreeMemory=wtsapi32.NewProc("WTSFreeMemory")
	registerWindowMessage=user32.NewProc("RegisterWindowMessageW")
	findWindow=user32.NewProc("FindWindowW")
	createMutex=kernel32.NewProc("CreateMutexW")
	closeHandle=kernel32.NewProc("CloseHandle")
)

const (
	wmDestroy=0x0002
	wmClose=0x0010
	wmQueryEndSession=0x0011
	wmEndSession=0x0016
	wmCommand=0x0111
	wmTimer=0x0113
	wmWtsSessionChange=0x02b1
	wmTray=0x8001
	wmLButtonUp=0x0202
	wmRButtonUp=0x0205
	idOnce=101
	idDeny=102
	id5=103
	id15=104
	id30=105
	id60=106
	idNext=107
	idArm=108
	idPause=109
	idRevoke=110
	idExit=111
	idShow=112
	// Stable, product-specific names; Local limits the mutex to the current session.
	instanceName=`Local\GobetweenApprove.9eb9f5c1-2eba-4c4c-9ef0-fe7aaa27b7a4`
	windowClassName="GobetweenApproveWindow.9eb9f5c1-2eba-4c4c-9ef0-fe7aaa27b7a4"
	activationName="GobetweenApprove.Show.9eb9f5c1-2eba-4c4c-9ef0-fe7aaa27b7a4"
	instanceTimeout=3*time.Second
	exitPromptStyle=0x0004|0x0020|0x0100 // MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2 (No)
	idYes=6
)

type point struct { X,Y int32 }
type winMessage struct {
	hwnd uintptr
	message uint32
	wParam,lParam uintptr
	time uint32
	pt point
	private uint32
}
type wndClassEx struct {
	size,style uint32
	proc uintptr
	clsExtra,wndExtra int32
	instance,icon,cursor,background uintptr
	menuName,className *uint16
	iconSm uintptr
}
// XP uses the V2 prefix ending immediately before guidItem. The app uses only
// NIF_MESSAGE/ICON/TIP. No Vista-era notify API or GUI framework is required.
type notifyIconData struct {
	size uint32
	hwnd uintptr
	id,flags,callback uint32
	icon uintptr
	tip [128]uint16
	state,stateMask uint32
	info [256]uint16
	version uint32
	infoTitle [64]uint16
	infoFlags uint32
	guidItem [16]byte
	balloonIcon uintptr
}

type application struct {
	b *broker
	gateway string
	hwnd,instance,icon uintptr
	status,details,countdown uintptr
	buttons map[int]uintptr
	shown *ticket
	settled bool
	revealAfter time.Time
	tray,registered,locked,listenerOK bool
	listener *listener
	taskbarMessage,activationMessage uint32
	confirmingExit bool
	desktopCheck func() bool // test seam; production always checks the input desktop
	sessionCheck func() bool // test seam; production always queries WTSConnectState
	exitQuestion func(uintptr)bool // test seam; production always asks via MessageBoxW
	activationCount int // count only in tests
	testMode bool
}

var currentApp *application // only accessed on the single locked UI thread
var windowCallback=syscall.NewCallback(windowProc)

func utf16(s string)*uint16 {
	p,err:=syscall.UTF16PtrFromString(strings.ReplaceAll(s,"\x00","�"))
	if err!=nil { panic(err) }
	return p
}
func setText(hwnd uintptr,s string) { if hwnd!=0 {setWindowText.Call(hwnd,uintptr(unsafe.Pointer(utf16(s))));} }
func enabled(hwnd uintptr,yes bool) {
	v:=uintptr(0);if yes {v=1}
	if hwnd!=0 { enableWindow.Call(hwnd,v) }
}
func box(text string) { messageBox.Call(0,uintptr(unsafe.Pointer(utf16(text))),uintptr(unsafe.Pointer(utf16("Gobetween Approve"))),0x10) }

func confirmExit(hwnd uintptr) bool {
	r,_,_:=messageBox.Call(hwnd,uintptr(unsafe.Pointer(utf16("Завершить Gobetween Approve?\r\nНовые запросы ASK будут отклоняться, ожидающие запросы и временные разрешения будут отменены."))),uintptr(unsafe.Pointer(utf16("Gobetween Approve — выход"))),exitPromptStyle)
	return r==idYes // any failure or dismissal is No
}

func activationID()(uint32,error){
	r,_,err:=registerWindowMessage.Call(uintptr(unsafe.Pointer(utf16(activationName))))
	if r==0{return 0,fmt.Errorf("не удалось зарегистрировать сообщение активации: %w",err)}
	return uint32(r),nil
}

// The mutex is a lifetime marker, never acquired/owned by a thread. A second
// launch may only post the registered Show message to the existing exact class.
// No configuration, authentication data or decisions cross this local channel.
func claimInstance()(uintptr,bool,error){
	h,_,err:=createMutex.Call(0,0,uintptr(unsafe.Pointer(utf16(instanceName))))
	if h==0{return 0,false,fmt.Errorf("не удалось проверить единственный экземпляр Approve: %w",err)}
	if err!=syscall.Errno(183){return h,false,nil} // ERROR_ALREADY_EXISTS
	defer closeHandle.Call(h)
	msg,e:=activationID();if e!=nil{return 0,false,e}
	deadline:=time.Now().Add(instanceTimeout)
	for {
		w,_,_:=findWindow.Call(uintptr(unsafe.Pointer(utf16(windowClassName))),0)
		if w!=0 {
			ok,_,_:=postMessage.Call(w,uintptr(msg),0,0)
			if ok!=0{return 0,true,nil}
		}
		if !time.Now().Before(deadline){return 0,false,errors.New("Gobetween Approve уже запущен в этом сеансе, но его окно недоступно. Повторите попытку.")}
		time.Sleep(50*time.Millisecond)
	}
}

func desktopName(h uintptr) string {
	if h==0 {return ""}
	var name [128]uint16
	var needed uint32
	ok,_,_:=getUserObjectInfo.Call(h,2,uintptr(unsafe.Pointer(&name[0])),uintptr(len(name)*2),uintptr(unsafe.Pointer(&needed)))
	if ok==0 {return ""}
	return syscall.UTF16ToString(name[:])
}
const (
	wtsCurrentSession=0xffffffff // DWORD WTS_CURRENT_SESSION
	wtsConnectState=8 // WTS_INFO_CLASS.WTSConnectState
	wtsActive=0 // WTS_CONNECTSTATE_CLASS.WTSActive
)

// The native API returns an allocated buffer containing a 32-bit enum, not a
// string or pointer-sized integer. Unknown/truncated/malformed/failure results
// are not authority; every nonnil returned buffer is released.
func queryActiveSession(query func(*unsafe.Pointer,*uint32)bool,free func(unsafe.Pointer)) bool {
	var buf unsafe.Pointer
	var size uint32
	ok:=query(&buf,&size)
	if buf!=nil{defer free(buf)}
	if !ok || buf==nil || size!=4 || uintptr(buf)%unsafe.Alignof(uint32(0))!=0 {return false}
	return *(*uint32)(buf)==wtsActive
}
func wtsSessionActive() bool {
	if wtsQuerySession.Find()!=nil || wtsFreeMemory.Find()!=nil{return false}
	return queryActiveSession(func(buf *unsafe.Pointer,size *uint32)bool{
		r,_,_:=wtsQuerySession.Call(0,wtsCurrentSession,wtsConnectState,uintptr(unsafe.Pointer(buf)),uintptr(unsafe.Pointer(size)))
		return r!=0
	},func(buf unsafe.Pointer){wtsFreeMemory.Call(uintptr(buf))})
}
func inputDesktopDefault() bool {
	h,_,_:=openInputDesktop.Call(0,0,1) // DESKTOP_READOBJECTS; never switch desktops
	if h==0 {return false}
	defer closeDesktop.Call(h)
	return strings.EqualFold(desktopName(h),"Default")
}
func inputDesktopAvailable() bool {
	// Called on the locked GUI thread only. The GUI must belong to Default.
	tid,_,_:=getCurrentThread.Call()
	own,_,_:=getThreadDesktop.Call(tid)
	return strings.EqualFold(desktopName(own),"Default") && inputDesktopDefault()
}
func currentSessionReady() bool {
	// Worker goroutines must not inspect their own thread desktop. The GUI
	// desktop was checked at arm; this fresh local session check independently
	// verifies WTSActive plus a currently accessible Default input desktop.
	// Disconnected sessions may have a Default desktop for future reconnects.
	return wtsSessionActive() && inputDesktopDefault() && wtsSessionActive()
}
func (a *application) refreshAvailability() {
	if a.listener!=nil { select {case <-a.listener.done:a.listenerOK=false;default:} }
	_,was,_,_,_:=a.b.state()
	check:=a.desktopCheck;if check==nil{check=inputDesktopAvailable}
	session:=a.sessionCheck;if session==nil{session=wtsSessionActive}
	available:=a.registered && !a.locked && a.listenerOK && a.listener!=nil && session() && check()
	if available!=was { a.b.availableSet(available) }
}
// Only the first successful initialization may invoke this. Unlock and later
// availability transitions intentionally never call it.
func (a *application) armAtStartup() bool {
	a.refreshAvailability()
	return a.b.arm() // checks availability, work hours and a successful audit write
}
func (a *application) control(class,title string,style uintptr,x,y,w,h,id int)(uintptr,error){
	p,_,err:=createWindow.Call(0,uintptr(unsafe.Pointer(utf16(class))),uintptr(unsafe.Pointer(utf16(title))),style,
		uintptr(x),uintptr(y),uintptr(w),uintptr(h),a.hwnd,uintptr(id),a.instance,0)
	if p==0 {return 0,fmt.Errorf("CreateWindowExW %s: %v",class,err)}
	font,_,_:=getStockObject.Call(17) // DEFAULT_GUI_FONT
	if font!=0 {sendMessage.Call(p,0x0030,font,1)}
	return p,nil
}
func (a *application) initWindow() error {
	a.buttons=map[int]uintptr{}
	a.instance,_,_=getModule.Call(0)
	a.icon,_,_=loadIcon.Call(0,32512)
	cursor,_,_:=loadCursor.Call(0,32512)
	name:=utf16(windowClassName)
	wc:=wndClassEx{size:uint32(unsafe.Sizeof(wndClassEx{})),proc:windowCallback,instance:a.instance,
		icon:a.icon,cursor:cursor,background:6,className:name,iconSm:a.icon}
	if r,_,e:=registerClass.Call(uintptr(unsafe.Pointer(&wc)));r==0 {
		// Re-registering in a test process is harmless, other errors are fatal.
		if e!=syscall.Errno(1410) {return fmt.Errorf("RegisterClassExW: %v",e)}
	}
	currentApp=a
	a.hwnd,_,_=createWindow.Call(0,uintptr(unsafe.Pointer(name)),uintptr(unsafe.Pointer(utf16("Gobetween Approve"))),
		0x00ca0000,0x80000000,0x80000000,660,435,0,0,a.instance,0)
	if a.hwnd==0 {return errors.New("cannot create operator window")}
	var err error
	const visible=0x50000000
	a.status,err=a.control("STATIC","",visible,12,10,625,25,0);if err!=nil{return err}
	// Multiline read-only scrollable text preserves the full authenticated names.
	a.details,err=a.control("EDIT","",visible|0x00200000|0x00800000|0x00010000|0x0004|0x0040|0x0800,12,40,625,135,0);if err!=nil{return err}
	a.countdown,err=a.control("STATIC","",visible,12,184,625,24,0);if err!=nil{return err}
	buttons:=[]struct{id int;text string;x,y,w int}{
		{idOnce,"Разрешить один раз",12,215,215},{idDeny,"Отказать",240,215,150},{idNext,"Следующий запрос",402,215,235},
		{id5,"На 5 мин",12,255,145},{id15,"На 15 мин",172,255,145},{id30,"На 30 мин",332,255,145},{id60,"На 60 мин",492,255,145},
		{idArm,"Включить ASK",12,305,145},{idPause,"Пауза",172,305,145},{idRevoke,"Отозвать всё",332,305,145},{idExit,"Выход",492,305,145},
	}
	for _,d:=range buttons {
		h,e:=a.control("BUTTON",d.text,visible|0x00010000,d.x,d.y,d.w,32,d.id)
		if e!=nil {return e};a.buttons[d.id]=h
	}
	setText(a.details,"Нет ожидающих запросов.")
	a.tick()
	return nil
}
func (a *application) addTray() bool {
	n:=notifyIconData{size:uint32(unsafe.Offsetof(notifyIconData{}.guidItem)),hwnd:a.hwnd,id:1,flags:7,callback:wmTray,icon:a.icon}
	tip,_:=syscall.UTF16FromString("Gobetween Approve")
	copy(n.tip[:],tip)
	ok,_,_:=shellNotifyIcon.Call(0,uintptr(unsafe.Pointer(&n))) // NIM_ADD
	a.tray=ok!=0
	return a.tray
}
func (a *application) deleteTray() {
	if !a.tray{return}
	n:=notifyIconData{size:uint32(unsafe.Offsetof(notifyIconData{}.guidItem)),hwnd:a.hwnd,id:1}
	shellNotifyIcon.Call(2,uintptr(unsafe.Pointer(&n)))
	a.tray=false
}
func (a *application) initSessionNotification() {
	if wtsRegister.Find()!=nil || wtsUnregister.Find()!=nil {
		a.b.event("session notifications unavailable; operator remains unavailable")
		return
	}
	ok,_,_:=wtsRegister.Call(a.hwnd,0)
	a.registered=ok!=0
	if !a.registered {a.b.event("session registration failed; operator remains unavailable")}
	a.refreshAvailability()
}
func (a *application) reveal() {
	if a.testMode{return}
	showWindow.Call(a.hwnd,9) // SW_RESTORE
	setForeground.Call(a.hwnd)
	flashWindow.Call(a.hwnd,1)
}
func (a *application) retireDisplay() {
	// After hiding an exhausted prompt, wait longer than a possible double-click
	// before displaying another. Existing concurrent prompts still need Next.
	a.shown=nil;a.settled=false
	if !a.testMode{showWindow.Call(a.hwnd,0)}
	ms,_,_:=getDoubleClickTime.Call()
	a.revealAfter=time.Now().Add(time.Duration(ms+100)*time.Millisecond)
}
func (a *application) tick() {
	if !a.testMode { a.refreshAvailability() }
	armed,available,nGrant,nPending,first:=a.b.state()
	status:="Пауза"
	if !available { status="Недоступно (сеанс, уведомления или слушатель)" } else if armed { status="ASK включён" }
	setText(a.status,fmt.Sprintf("%s | разрешений: %d | запросов: %d",status,nGrant,nPending))
	enabled(a.buttons[idArm],available&&!armed)
	enabled(a.buttons[idPause],armed)
	enabled(a.buttons[idRevoke],nGrant>0 || nPending>0)
	// Never silently swap an expired/answered request for the next request:
	// explicit Next or closing the current window releases the displayed ID.
	if a.shown==nil && first!=nil && !time.Now().Before(a.revealAfter) {
		a.shown=first;a.settled=false
		r:=first.req
		setText(a.details,fmt.Sprintf("Шлюз: %s\r\nПубликация: %s\r\nАдрес слушателя: %s\r\nКлиент: %s",a.gateway,r.Publication,first.scope.listener,r.Remote))
		a.reveal()
	}
	if a.shown==nil {setText(a.details,"Нет ожидающих запросов.");setText(a.countdown,"")}
	live:=false
	if a.shown!=nil {
		live=armed && !a.settled && first!=nil && first.req.ID==a.shown.req.ID
		if live {
			seconds:=(time.Until(a.shown.deadline)+time.Second-1)/time.Second
			if seconds<=0 { live=false }
			if live {setText(a.countdown,fmt.Sprintf("Осталось: %d сек.",seconds))}
		}
		if !live { a.settled=true;setText(a.countdown,"Запрос завершён, отменён или истёк.") }
	}
	for _,id:=range []int{idOnce,idDeny,id5,id15,id30,id60} {enabled(a.buttons[id],live)}
	enabled(a.buttons[idNext],a.shown!=nil && a.settled)
	if a.shown!=nil && a.settled && first==nil {
		a.retireDisplay()
		setText(a.details,"Нет ожидающих запросов.");setText(a.countdown,"")
		enabled(a.buttons[idNext],false)
	}
}
func (a *application) requestExit() {
	if a.confirmingExit || a.hwnd==0{return}
	a.confirmingExit=true
	ask:=a.exitQuestion;if ask==nil{ask=confirmExit}
	yes:=ask(a.hwnd)
	a.confirmingExit=false
	if yes && a.hwnd!=0 { a.b.pause();destroyWindow.Call(a.hwnd) }
}
func (a *application) command(id int) {
	// No decision, pause, grant or queue change occurs merely by asking to exit.
	if id==idExit {a.requestExit();return}
	// For explicit allow, refresh input desktop immediately, not just on timer.
	if !a.testMode {a.refreshAvailability()}
	switch id {
	case idArm: a.b.arm()
	case idPause: a.b.pause()
	case idRevoke: a.b.revoke()
	case idShow: a.reveal()
	case idNext:
		if a.settled {a.shown=nil;a.settled=false}
	case idOnce,idDeny,id5,id15,id30,id60:
		if a.shown!=nil && !a.settled {
			d:=map[int]time.Duration{id5:5*time.Minute,id15:15*time.Minute,id30:30*time.Minute,id60:60*time.Minute}[id]
			a.b.resolve(a.shown.req.ID,id!=idDeny,d)
			a.settled=true
		}
	}
	a.tick()
}
func (a *application) trayMenu() {
	menu,_,_:=createPopupMenu.Call()
	if menu==0 {return}
	defer destroyMenu.Call(menu)
	for _,x:=range []struct{id int;title string}{{idShow,"Открыть"},{idArm,"Включить ASK"},{idPause,"Пауза"},{idRevoke,"Отозвать все разрешения"},{idExit,"Выход"}}{
		appendMenu.Call(menu,0,uintptr(x.id),uintptr(unsafe.Pointer(utf16(x.title))))
	}
	var p point;getCursorPos.Call(uintptr(unsafe.Pointer(&p)))
	setForeground.Call(a.hwnd)
	cmd,_,_:=trackPopupMenu.Call(menu,0x0102,uintptr(p.X),uintptr(p.Y),0,a.hwnd,0)
	postMessage.Call(a.hwnd,0,0,0)
	if cmd!=0 {a.command(int(cmd))}
}
func windowProc(hwnd uintptr,msg uint32,w,l uintptr) uintptr {
	a:=currentApp
	if a==nil {r,_,_:=defWindowProc.Call(hwnd,uintptr(msg),w,l);return r}
	switch msg {
	case wmCommand:
		id:=int(w&0xffff)
		if _,ok:=a.buttons[id];ok {a.command(id);return 0}
	case wmTimer: a.tick();return 0
	case wmTray:
		if uint32(l)==wmRButtonUp {a.trayMenu()} else if uint32(l)==wmLButtonUp {a.reveal()}
		return 0
	case wmWtsSessionChange:
		switch w {
		case 2,4,6,7: // console/remote disconnect, logoff, lock
			a.locked=true;a.b.availableSet(false)
			showWindow.Call(a.hwnd,0)
			a.shown=nil;a.settled=false
		case 1,3,5,8: // connect, logon, unlock: never restore grants or arm automatically
			a.locked=false;a.refreshAvailability()
		}
		a.tick();return 0
	case wmClose:
		if a.shown!=nil && !a.settled {a.b.resolve(a.shown.req.ID,false,0)}
		a.retireDisplay();return 0
	case wmQueryEndSession: a.b.pause();return 1
	case wmEndSession: if w!=0 {a.b.pause();destroyWindow.Call(hwnd)};return 0
	case wmDestroy:
		a.b.availableSet(false)
		killTimer.Call(hwnd,1)
		if a.registered {wtsUnregister.Call(hwnd)}
		a.deleteTray()
		a.hwnd=0
		postQuit.Call(0);return 0
	}
	if a.activationMessage!=0 && msg==a.activationMessage {
		// Intentionally ignore both parameters. This message cannot arm, permit,
		// deny or modify any request/grant. It only makes the original window visible.
		if a.testMode{a.activationCount++}
		if a.hwnd!=0{a.reveal()}
		return 0
	}
	if a.taskbarMessage!=0 && msg==a.taskbarMessage {
		if !a.addTray() { a.b.pause();a.reveal() }
		return 0
	}
	r,_,_:=defWindowProc.Call(hwnd,uintptr(msg),w,l);return r
}

func openLog(c config,path string)(*os.File,error) {
	f,err:=os.OpenFile(c.LogFile,os.O_WRONLY|os.O_CREATE|os.O_APPEND,0600)
	if err!=nil{return nil,errors.New("cannot open log file")}
	info,err:=f.Stat()
	if err!=nil {f.Close();return nil,err}
	for _,p:=range []string{path,c.SecretFile} {
		other,e:=os.Stat(p)
		if e!=nil || os.SameFile(info,other) {f.Close();return nil,errors.New("log overlaps config/secret or cannot verify identity")}
	}
	return f,nil
}
func run(path string,check bool) error {
	if !check {
		h,already,err:=claimInstance()
		if err!=nil{return err}
		if already{return nil}
		defer closeHandle.Call(h)
	}
	c,gateway,key,hours,err:=loadConfig(path)
	if err!=nil {return err}
	if check {fmt.Println("configuration and key valid");return nil}
	f,err:=openLog(c,path);if err!=nil{return err};defer f.Close()
	logger:=log.New(f,"",log.LstdFlags)
	b:=newBroker(c.MaxPending,hours,logger)
	b.sessionReady=currentSessionReady // immutable before the listener starts
	l,err:=net.Listen("tcp",c.Listen)
	if err!=nil{
		if errors.Is(err,syscall.Errno(10048)){return fmt.Errorf("Адрес прослушивания %s занят другим процессом. Выберите свободный порт.",c.Listen)}
		return fmt.Errorf("Не удалось открыть адрес прослушивания %s: %w",c.Listen,err)
	}
	defer l.Close()
	runtime.LockOSThread();defer runtime.UnlockOSThread()
	msgID,err:=activationID();if err!=nil{return err}
	a:=&application{b:b,gateway:gateway.String(),listenerOK:true,activationMessage:msgID}
	if err:=a.initWindow();err!=nil{return err}
	if !a.addTray(){destroyWindow.Call(a.hwnd);return errors.New("cannot register notification-area icon")}
	taskbar,_,_:=registerWindowMessage.Call(uintptr(unsafe.Pointer(utf16("TaskbarCreated"))))
	a.taskbarMessage=uint32(taskbar)
	a.initSessionNotification()
	s:=startListener(l,gateway,key,b);a.listener=s;defer s.Close()
	if r,_,_:=setTimer.Call(a.hwnd,1,200,0);r==0 {destroyWindow.Call(a.hwnd);return errors.New("cannot create UI timer")}
	if err:=b.event("started; listen=%q gateway=%q revision=%q",c.Listen,gateway.String(),revision);err!=nil{
		destroyWindow.Call(a.hwnd);return errors.New("Не удалось записать журнал запуска Approve.")
	}
	if !a.armAtStartup(){b.event("startup remained paused: readiness, work hours or audit check failed")}
	a.tick()
	a.reveal()
	var msg winMessage
	for {
		r,_,e:=getMessage.Call(uintptr(unsafe.Pointer(&msg)),0,0,0)
		if int32(r)==-1 {b.pause();return fmt.Errorf("GetMessageW: %v",e)}
		if r==0 {break}
		translateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		dispatchMessage.Call(uintptr(unsafe.Pointer(&msg)))
	}
	logger.Printf("stopped")
	return nil
}
func main() {
	exe,_:=os.Executable()
	cfg:=flag.String("config",filepath.Join(filepath.Dir(exe),"approve.json"),"operator JSON config")
	check:=flag.Bool("check-config",false,"validate config and key without listening")
	version:=flag.Bool("version",false,"print version and exit")
	flag.Parse()
	if *version {fmt.Printf("Gobetween Approve v1.2 (%s)\n",revision);return}
	if err:=run(*cfg,*check);err!=nil {
		fmt.Fprintln(os.Stderr,err)
		if !*check {box(err.Error())}
		os.Exit(1)
	}
}
