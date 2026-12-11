// Rewrite getaddrinfo results for MediaMarkt hosts to 127.0.0.1:8001 (mitmproxy transparent).
var gai = Module.findGlobalExportByName("getaddrinfo");
var PORT_BE = 0x411f; // 8001 little-endian bytes -> network 0x1f41

function interesting(name) {
  if (!name) return false;
  name = name.toLowerCase();
  return name.indexOf("mediamarkt.") >= 0 || name === "mediamarkt.pl" || name.indexOf(".mediamarkt.") >= 0;
}

Interceptor.attach(gai, {
  onEnter: function (args) {
    try { this.name = args[0].readCString(); } catch (e) { this.name = null; }
    this.resPtr = args[3];
    this.want = interesting(this.name);
  },
  onLeave: function (rv) {
    if (!this.want || rv.toInt32() !== 0) return;
    try {
      var p = this.resPtr.readPointer();
      var n = 0;
      while (!p.isNull() && n < 16) {
        var fam = p.add(4).readU16();
        var addr = p.add(24).readPointer();
        if (addr.isNull()) { p = p.add(40).readPointer(); n++; continue; }
        if (fam === 2) {
          addr.writeU16(2);
          addr.writeU16(PORT_BE);
          addr.writeU32(0x0100007f);
          p.add(16).writeU32(16);
        } else if (fam === 10) {
          addr.writeU16(10);
          addr.writeU16(PORT_BE);
          addr.writeU32(0);
          var a6 = new Uint8Array([0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]);
          addr.add(8).writeByteArray(a6.buffer);
          addr.add(24).writeU32(0);
          p.add(16).writeU32(28);
        }
        p = p.add(40).readPointer(); // ai_next (arm64)
        n++;
      }
      console.log("[dns-redirect] " + this.name);
    } catch (e) { console.log("[dns-redirect-err] " + e); }
  }
});
console.log("[+] dns redirect installed");
