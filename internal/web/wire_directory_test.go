package web

import (
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	goldap "github.com/go-ldap/ldap/v3"
	"github.com/stretchr/testify/require"
)

// wireEntry is one entry the in-process LDAP server returns.
type wireEntry struct {
	dn    string
	attrs [][2]string // attribute name and one value, in the order sent; equal names in a row are one attribute
}

// wireSearch is a search as the in-process LDAP server received it.
type wireSearch struct {
	base       string
	filter     string
	attributes []string
}

// wireDirectory is an LDAP server on a loopback listener that answers Bind,
// Search and Unbind, so that a real simple-ldap-go client and its evaluation
// run against attribute names the test chooses, such as upper-case ones that
// no OpenLDAP container returns.
type wireDirectory struct {
	listener net.Listener
	answer   func(wireSearch) []wireEntry
	// bind is the result code of a bind; nil accepts every bind.
	bind func(dn, password string) uint16
	// failSearch is the result code of every search; 0 lets answer decide.
	failSearch atomic.Uint32
	wg         sync.WaitGroup
	done       chan struct{}
}

func newWireDirectory(t *testing.T, answer func(wireSearch) []wireEntry) *wireDirectory {
	t.Helper()

	return newWireDirectoryWithBind(t, nil, answer)
}

// newWireDirectoryWithBind is newWireDirectory with a server that answers a
// bind with the result code that bind returns.
func newWireDirectoryWithBind(
	t *testing.T, bind func(dn, password string) uint16, answer func(wireSearch) []wireEntry,
) *wireDirectory {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	d := &wireDirectory{listener: listener, answer: answer, bind: bind, done: make(chan struct{})}
	d.wg.Add(1)

	go d.serve()

	t.Cleanup(func() {
		close(d.done)
		_ = listener.Close()
		d.wg.Wait()
	})

	return d
}

func (d *wireDirectory) url() string { return "ldap://" + d.listener.Addr().String() }

func (d *wireDirectory) serve() {
	defer d.wg.Done()

	for {
		conn, err := d.listener.Accept()
		if err != nil {
			return
		}

		d.wg.Add(1)

		go d.serveConn(conn)
	}
}

func (d *wireDirectory) serveConn(conn net.Conn) {
	defer d.wg.Done()
	defer func() { _ = conn.Close() }()

	go func() {
		<-d.done
		_ = conn.Close()
	}()

	for {
		packet, err := ber.ReadPacket(conn)
		if err != nil || len(packet.Children) < 2 {
			return
		}

		id, _ := packet.Children[0].Value.(int64)
		op := packet.Children[1]

		switch op.Tag {
		case goldap.ApplicationBindRequest:
			writeLDAPResult(conn, id, goldap.ApplicationBindResponse, d.bindResult(op))
		case goldap.ApplicationUnbindRequest:
			return
		case goldap.ApplicationSearchRequest:
			req := wireSearch{}
			req.base, _ = op.Children[0].Value.(string)
			req.filter, _ = goldap.DecompileFilter(op.Children[6])

			for _, a := range op.Children[7].Children {
				name, _ := a.Value.(string)
				req.attributes = append(req.attributes, name)
			}

			code := uint16(d.failSearch.Load())
			if code == goldap.LDAPResultSuccess {
				for _, e := range d.answer(req) {
					writeLDAPEntry(conn, id, e)
				}
			}

			writeLDAPResult(conn, id, goldap.ApplicationSearchResultDone, code)
		default:
			// Abandon and the rest get no answer.
		}
	}
}

// bindResult is the result code of the simple bind request op.
func (d *wireDirectory) bindResult(op *ber.Packet) uint16 {
	if d.bind == nil || len(op.Children) < 3 {
		return goldap.LDAPResultSuccess
	}

	dn, _ := op.Children[1].Value.(string)

	return d.bind(dn, op.Children[2].Data.String())
}

func ldapEnvelope(id int64, op *ber.Packet) []byte {
	envelope := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "LDAP Response")
	envelope.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagInteger, id, "MessageID"))
	envelope.AppendChild(op)

	return envelope.Bytes()
}

func writeLDAPEntry(conn net.Conn, id int64, e wireEntry) {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, goldap.ApplicationSearchResultEntry, nil, "")
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.dn, "DN"))

	attrs := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attributes")
	for i := 0; i < len(e.attrs); {
		name := e.attrs[i][0]
		attr := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSequence, nil, "Attribute")
		attr.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, name, "Type"))

		values := ber.Encode(ber.ClassUniversal, ber.TypeConstructed, ber.TagSet, nil, "Values")
		for ; i < len(e.attrs) && e.attrs[i][0] == name; i++ {
			values.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, e.attrs[i][1], "Value"))
		}

		attr.AppendChild(values)
		attrs.AppendChild(attr)
	}

	op.AppendChild(attrs)
	_, _ = conn.Write(ldapEnvelope(id, op))
}

func writeLDAPResult(conn net.Conn, id int64, tag ber.Tag, code uint16) {
	op := ber.Encode(ber.ClassApplication, ber.TypeConstructed, tag, nil, "")
	op.AppendChild(ber.NewInteger(ber.ClassUniversal, ber.TypePrimitive, ber.TagEnumerated, int64(code), "resultCode"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "matchedDN"))
	op.AppendChild(ber.NewString(ber.ClassUniversal, ber.TypePrimitive, ber.TagOctetString, "", "diagnosticMessage"))
	_, _ = conn.Write(ldapEnvelope(id, op))
}

// ppolicySchemaTypes are the attributeTypes values of a subschema that
// defines the ppolicy lock attributes.
func ppolicySchemaTypes() [][2]string {
	var types [][2]string
	for i, name := range []string{"pwdAccountLockedTime", "pwdAccountTmpLockoutEnd", "pwdPolicySubentry"} {
		types = append(types, [2]string{
			"attributeTypes",
			"( 1.3.6.1.4.1.42." + strconv.Itoa(i) + " NAME '" + name + "' EQUALITY generalizedTimeMatch )",
		})
	}

	return types
}

// upperCaseDirectory answers like an LDAP server that returns every attribute
// name in upper case, which RFC 4512 (section 2.5) allows. user holds the
// attributes of every entry but the one at policyDN, which holds policy. A base search for "1.1"
// with the filter (!(attr=*)) matches when the entry has no such attribute,
// and the root DSE names a subschema that lists the ppolicy types.
func upperCaseDirectory(user [][2]string, policyDN string, policy [][2]string) func(wireSearch) []wireEntry {
	const schemaDN = "cn=Subschema"

	return func(req wireSearch) []wireEntry {
		attrs := user
		if strings.EqualFold(req.base, policyDN) {
			attrs = policy
		}

		switch {
		case req.base == "":
			return upperCaseEntry("", [][2]string{{"subschemaSubentry", schemaDN}})
		case strings.EqualFold(req.base, schemaDN):
			return upperCaseEntry(schemaDN, ppolicySchemaTypes())
		case len(req.attributes) == 1 && req.attributes[0] == "1.1":
			return absenceProbe(req, attrs)
		default:
			return upperCaseEntry(req.base, attrs)
		}
	}
}

// upperCaseEntry is the entry dn with every attribute name in upper case.
func upperCaseEntry(dn string, attrs [][2]string) []wireEntry {
	out := make([][2]string, 0, len(attrs))
	for _, a := range attrs {
		out = append(out, [2]string{strings.ToUpper(a[0]), a[1]})
	}

	return []wireEntry{{dn: dn, attrs: out}}
}

// absenceProbe answers a base search with the filter (!(attr=*)): the entry
// matches when it has no such attribute.
func absenceProbe(req wireSearch, attrs [][2]string) []wireEntry {
	name := strings.TrimSuffix(strings.TrimPrefix(req.filter, "(!("), "=*))")
	for _, a := range attrs {
		if strings.EqualFold(a[0], name) {
			return nil
		}
	}

	return []wireEntry{{dn: req.base}}
}
