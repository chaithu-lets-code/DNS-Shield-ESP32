// Compile actual firmware DNS functions against small host-side UDP mocks.
// Requires Node.js and a C++11 compiler; does not connect to a device.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const source = fs.readFileSync(path.join(__dirname, '../src/main.cpp'), 'utf8');
function section(start, end) {
  const a = source.indexOf(start), b = source.indexOf(end, a + start.length);
  assert(a >= 0 && b > a, `firmware section not found: ${start}`);
  return source.slice(a, b);
}
const harness = String.raw`
#include <algorithm>
#include <cassert>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <deque>
#include <vector>
using namespace std;
struct IPAddress { int n; IPAddress(int v=0): n(v) {} bool operator!=(const IPAddress& b) const { return n != b.n; } };
struct Packet { IPAddress ip; uint16_t port; vector<uint8_t> data; };
struct MockUDP {
  deque<Packet> incoming; vector<Packet> sent; Packet next;
  bool beginPacket(IPAddress ip, uint16_t port) { next = {ip,port,{}}; return true; }
  size_t write(const uint8_t* b, size_t n) { next.data.insert(next.data.end(), b, b+n); return n; }
  bool endPacket() { sent.push_back(next); return true; }
  int parsePacket() { return incoming.empty() ? 0 : (int)incoming.front().data.size(); }
  IPAddress remoteIP() { return incoming.front().ip; }
  uint16_t remotePort() { return incoming.front().port; }
  int read(uint8_t* b, size_t n) { auto p=incoming.front(); incoming.pop_front(); n=min(n,p.data.size()); memcpy(b,p.data.data(),n); return (int)n; }
};
static uint32_t clockMs=1000;
static uint32_t millis() { return clockMs; }
static uint32_t esp_random() { return 0x1234; }
static const size_t DNS_CACHE_ENTRIES=8, DNS_CACHE_QUERY_SIZE=300, DNS_CACHE_RESPONSE_SIZE=512, DNS_CACHE_TTL_FIELDS=16, DNS_PENDING_COUNT=8;
static const uint32_t DNS_TIMEOUT_MS=2000;
static const uint16_t UPSTREAM_PORT=53;
static uint8_t buf[1536];
static uint32_t dnsCacheHits=0;
static IPAddress upstreamDns(9);
static MockUDP dnsServer, upstreamCli;
static void clearUdpRx(MockUDP&) {}
` + section('static const size_t QUERY_LOG_CAPACITY', 'struct DnsCacheEntry {') +
section('struct DnsCacheEntry {', 'static void clearUdpRx(') +
section('static size_t parseQuery(', '// ---------- web ----------') +
section('static uint16_t allocateDnsTransactionId()', 'static bool handleDns()') + String.raw`
int main() {
  recordQuery("not-recorded.example", false);
  assert(!queryLogEnabled && queryLogCount==0);
  queryLogEnabled=true;
  const char unusual[]={'a',(char)0xff,'\n','b',0};
  recordQuery(unusual,true);
  assert(queryLogCount==1 && !strcmp(queryLog[0].domain,"a??b") && queryLog[0].blocked);
  for(int i=0;i<10;i++) recordQuery("example.com",false);
  assert(queryLogCount==QUERY_LOG_CAPACITY);
  clearQueryLog(); assert(queryLogCount==0 && queryLogNext==0 && queryLog[0].domain[0]==0);
  // Standard query: WWW.Example.com A IN.
  vector<uint8_t> q={0xab,0xcd,1,0,0,1,0,0,0,0,0,0,3,'W','W','W',7,'E','x','a','m','p','l','e',3,'c','o','m',0,0,1,0,1};
  char name[256]; uint16_t type=0; int end=0;
  assert(parseQuery(q.data(),q.size(),name,&type,&end)==11);
  assert(!strcmp(name,"example.com") && type==1 && end==(int)q.size());
  assert(!parseQuery(q.data(),12,name,&type,&end));
  vector<uint8_t> invalid=q; invalid[12]=0xc0;
  assert(!parseQuery(invalid.data(),invalid.size(),name,&type,&end));
  invalid=q; invalid[12]=63;
  assert(!parseQuery(invalid.data(),invalid.size(),name,&type,&end));
  assert(cacheableQuery(q.data(),q.size(),q.size()));
  invalid=q; invalid[2]=0;
  assert(!cacheableQuery(invalid.data(),invalid.size(),invalid.size()));
  vector<uint8_t> response=q; response[2]=0x81; response[3]=0x80; response[7]=1;
  const uint8_t answer[]={0xc0,0x0c,0,1,0,1,0,0,0,10,0,4,1,2,3,4};
  response.insert(response.end(),answer,answer+sizeof(answer));
  storeCachedDnsResponse(q.data(),q.size(),q.size(),response.data(),response.size());
  uint8_t out[512]; vector<uint8_t> other=q; other[0]=0x44; other[1]=0x55;
  clockMs+=3000;
  int n=findCachedDnsResponse(other.data(),other.size(),other.size(),out);
  assert(n==(int)response.size() && out[0]==0x44 && out[1]==0x55);
  assert(dnsRead32(out+q.size()+6)==7 && dnsCacheHits==1);
  clockMs+=7000;
  assert(!findCachedDnsResponse(other.data(),other.size(),other.size(),out));
  invalid=response; invalid[invalid.size()-10]=0; invalid[invalid.size()-9]=0; invalid[invalid.size()-8]=0; invalid[invalid.size()-7]=0;
  storeCachedDnsResponse(q.data(),q.size(),q.size(),invalid.data(),invalid.size());
  assert(!findCachedDnsResponse(q.data(),q.size(),q.size(),out));

  assert(queueUpstreamDns(q.data(),q.size(),q.size(),IPAddress(2),4321));
  assert(upstreamCli.sent.size()==1 && upstreamCli.sent.back().ip.n==9);
  auto forwarded=upstreamCli.sent.back().data;
  assert(dnsRead16(forwarded.data())==0x1234 && dnsRead16(forwarded.data())!=0xabcd);
  response[0]=forwarded[0]; response[1]=forwarded[1];
  upstreamCli.incoming.push_back({IPAddress(8),53,response}); // spoofed source
  upstreamCli.incoming.push_back({IPAddress(9),54,response}); // wrong port
  invalid=response; invalid[13]='X';
  upstreamCli.incoming.push_back({IPAddress(9),53,invalid}); // wrong question
  invalid=response; invalid[1]++;
  upstreamCli.incoming.push_back({IPAddress(9),53,invalid}); // wrong transaction ID
  handleDnsUpstream(); assert(dnsServer.sent.empty() && pendingDns[0].pending);
  upstreamCli.incoming.push_back({IPAddress(9),53,response});
  handleDnsUpstream();
  assert(dnsServer.sent.size()==1 && dnsServer.sent.back().ip.n==2 && dnsServer.sent.back().port==4321);
  assert(dnsRead16(dnsServer.sent.back().data.data())==0xabcd && !pendingDns[0].pending);
  assert(queueUpstreamDns(q.data(),q.size(),q.size(),IPAddress(3),1234));
  clockMs+=DNS_TIMEOUT_MS; handleDnsUpstream();
  assert(dnsServer.sent.size()==2 && (dnsServer.sent.back().data[3]&15)==2 && !pendingDns[0].pending);
}
`;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'esp-dns-test-'));
try {
  const exe = path.join(dir, 'dns-test');
  const compile = spawnSync(process.env.CXX || 'c++', ['-std=c++11', '-x', 'c++', '-', '-o', exe], { input: harness, encoding: 'utf8' });
  if (compile.status !== 0) throw new Error(compile.stderr || `compiler failed: ${compile.error}`);
  const run = spawnSync(exe, [], { encoding: 'utf8' });
  if (run.status !== 0) throw new Error(run.stderr || `DNS test failed: ${run.error}`);
  console.log('DNS parsing, cache, forwarding, and timeout checks passed.');
} finally { fs.rmSync(dir, { recursive: true, force: true }); }