// Package approval defines the authenticated one-request/one-response protocol.
package approval

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

const (
	Version = 1
	maxFrame = 4096
	maxTimeout = 5*time.Minute
)

var (
	ErrDenied = errors.New("approval denied")
	ErrBusy = errors.New("approval queue full")
	ErrInvalid = errors.New("invalid approval message")
)

type Key [32]byte

// ReadKey reads a dedicated file containing a 32-byte random key in hex.
// Never log the key or the contents of this file.
func ReadKey(path string) (Key,error) {
	var key Key
	f,err:=os.Open(path)
	if err!=nil { return key,errors.New("cannot open approval secret file") }
	defer f.Close()
	raw,err:=io.ReadAll(io.LimitReader(f,257))
	if err!=nil || len(raw)>256 { return key,errors.New("cannot read approval secret file") }
	s:=strings.TrimSpace(string(raw))
	if len(s)!=64 { return key,errors.New("approval secret must be 64 hexadecimal characters") }
	n,err:=hex.Decode(key[:],[]byte(s))
	if n!=len(key) || err!=nil || key==(Key{}) { return Key{},errors.New("invalid approval secret") }
	return key,nil
}

type Request struct {
	Version int `json:"v"`
	ID string `json:"id"`
	Publication string `json:"publication"`
	Local string `json:"local"`
	Remote string `json:"remote"`
	RemainingMS int64 `json:"remaining_ms"`
}

type Response struct {
	Version int `json:"v"`
	ID string `json:"id"`
	Decision string `json:"decision"`
}

type envelope struct {
	Body []byte `json:"body"`
	MAC []byte `json:"mac"`
}

func validID(id string) bool {
	if len(id)!=32 || id!=strings.ToLower(id) { return false }
	_,err:=hex.DecodeString(id)
	return err==nil
}

func validRequest(r Request) bool {
	return r.Version==Version && validID(r.ID) && r.Publication!="" &&
		len(r.Publication)<=512 && r.Local!="" && len(r.Local)<=256 && r.Remote!="" &&
		len(r.Remote)<=256 && r.RemainingMS>0 && r.RemainingMS<=maxTimeout.Milliseconds()
}

func validResponse(r Response) bool {
	return r.Version==Version && validID(r.ID) && (r.Decision=="allow" || r.Decision=="deny")
}

func mac(key Key, direction string, body []byte) []byte {
	h:=hmac.New(sha256.New,key[:])
	h.Write([]byte("gobetween-approval-v1/"+direction+"\x00"))
	h.Write(body)
	return h.Sum(nil)
}

// Reject extra/duplicate fields and noncanonical bodies rather than allowing
// different parsers to interpret authenticated data differently.
func decodeExact(raw []byte, v any) error {
	if err:=json.Unmarshal(raw,v);err!=nil { return ErrInvalid }
	again,err:=json.Marshal(v)
	if err!=nil || !bytes.Equal(raw,again) { return ErrInvalid }
	return nil
}

func writeAll(w io.Writer,b []byte) error {
	for len(b)>0 {
		n,err:=w.Write(b)
		if n<0 || n>len(b) { return io.ErrShortWrite }
		if err!=nil { return err }
		if n==0 { return io.ErrShortWrite }
		b=b[n:]
	}
	return nil
}

func writeMessage(w io.Writer,key Key,direction string,v any) error {
	body,err:=json.Marshal(v)
	if err!=nil { return ErrInvalid }
	raw,err:=json.Marshal(envelope{Body:body,MAC:mac(key,direction,body)})
	if err!=nil || len(raw)==0 || len(raw)>maxFrame { return ErrInvalid }
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:],uint32(len(raw)))
	if err:=writeAll(w,hdr[:]);err!=nil { return err }
	return writeAll(w,raw)
}

func readMessage(r io.Reader,key Key,direction string,v any) error {
	var hdr [4]byte
	if _,err:=io.ReadFull(r,hdr[:]);err!=nil { return err }
	n:=binary.BigEndian.Uint32(hdr[:])
	if n==0 || n>maxFrame { return ErrInvalid }
	raw:=make([]byte,n)
	if _,err:=io.ReadFull(r,raw);err!=nil { return err }
	var e envelope
	if err:=decodeExact(raw,&e);err!=nil { return err }
	if len(e.MAC)!=sha256.Size || !hmac.Equal(e.MAC,mac(key,direction,e.Body)) { return ErrInvalid }
	return decodeExact(e.Body,v)
}

func WriteRequest(w io.Writer,key Key,r Request) error {
	if !validRequest(r) { return ErrInvalid }
	return writeMessage(w,key,"request",r)
}
func ReadRequest(r io.Reader,key Key) (Request,error) {
	var req Request
	if err:=readMessage(r,key,"request",&req);err!=nil { return Request{},err }
	if !validRequest(req) { return Request{},ErrInvalid }
	return req,nil
}
func WriteResponse(w io.Writer,key Key,r Response) error {
	if !validResponse(r) { return ErrInvalid }
	return writeMessage(w,key,"response",r)
}
func ReadResponse(r io.Reader,key Key) (Response,error) {
	var resp Response
	if err:=readMessage(r,key,"response",&resp);err!=nil { return Response{},err }
	if !validResponse(resp) { return Response{},ErrInvalid }
	return resp,nil
}

// Pool is shared by every approval endpoint in the process.
type Pool struct {
	pending chan struct{}
}

func NewPool(maxPending int) (*Pool, error) {
	if maxPending < 1 || maxPending > 1024 {
		return nil, errors.New("invalid process-wide approval limit")
	}
	return &Pool{pending: make(chan struct{}, maxPending)}, nil
}

// Client has immutable endpoint configuration and a shared process-wide pool.
type Client struct {
	address string
	key Key
	timeout time.Duration
	pending chan struct{}
}
func NewClient(address string, key Key, timeout time.Duration, maxPending int) (*Client, error) {
	pool, err := NewPool(maxPending)
	if err != nil { return nil, err }
	return NewClientWithPool(address, key, timeout, pool)
}

func ValidTimeout(timeout time.Duration) bool {
	return timeout > 0 && timeout <= maxTimeout
}

func NewClientWithPool(address string, key Key, timeout time.Duration, pool *Pool) (*Client, error) {
	host, p, err := net.SplitHostPort(address)
	port, perr := strconv.Atoi(p)
	if err != nil || perr != nil || host == "" || port < 1 || port > 65535 ||
		!ValidTimeout(timeout) || pool == nil || key == (Key{}) {
		return nil, errors.New("invalid approval endpoint configuration")
	}
	return &Client{address: address, key: key, timeout: timeout, pending: pool.pending}, nil
}

// Authorize holds a pool slot for at most timeout. One random request ID and one
// connection bind the response to this particular client socket. Never retry.
// The returned deadline must also be checked when admitting the socket.
func (c *Client) Authorize(parent context.Context,publication,local,remote string) (time.Time,error) {
	select {
	case <-parent.Done(): return time.Time{},parent.Err()
	case c.pending<-struct{}{}:
	default: return time.Time{},ErrBusy
	}
	defer func(){<-c.pending}()
	ctx,cancel:=context.WithTimeout(parent,c.timeout)
	defer cancel()
	deadline,_:=ctx.Deadline()
	var id [16]byte
	if _,err:=rand.Read(id[:]);err!=nil { return time.Time{},err }
	conn,err:=(&net.Dialer{}).DialContext(ctx,"tcp",c.address)
	if err!=nil { return time.Time{},err }
	defer conn.Close()
	stop:=context.AfterFunc(ctx,func(){_ = conn.Close()})
	defer stop()
	if err:=conn.SetDeadline(deadline);err!=nil { return time.Time{},err }
	req:=Request{Version:Version,ID:hex.EncodeToString(id[:]),Publication:publication,
		Local:local,Remote:remote,RemainingMS:time.Until(deadline).Milliseconds()}
	if err:=WriteRequest(conn,c.key,req);err!=nil { return time.Time{},err }
	resp,err:=ReadResponse(conn,c.key)
	if err!=nil { return time.Time{},err }
	if ctx.Err()!=nil || !time.Now().Before(deadline) { return time.Time{},context.DeadlineExceeded }
	if resp.ID!=req.ID { return time.Time{},ErrInvalid }
	if resp.Decision!="allow" { return time.Time{},ErrDenied }
	return deadline,nil
}
