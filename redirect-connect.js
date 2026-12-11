// Redirect outbound TCP :443 to the local mitmproxy transparent listener :8001.
var connect = Module.findGlobalExportByName("connect");
var errnoFn = Module.findGlobalExportByName("__errno");
function errnoVal() { try { return errnoFn().readS32(); } catch (e) { return -999; } }
var PORT_BE = 0x411f; // 8001 in little-endian U16 -> network byte order 0x1f41
Interceptor.attach(connect, {
  onEnter: function (args) {
    try {
      this.fd = args[0].toInt32();
      var sa = args[1];
      var fam = sa.readU16();
      this.fam = fam;
      var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
      if (port !== 443) return;
      if (fam === 2) {
        var ip = sa.add(4).readU32();
        if ((ip & 0xff) === 0x7f) return;
        var b4 = Memory.alloc(16);
        b4.writeU16(2);
        b4.writeU16(PORT_BE);
        b4.writeU32(0x0100007f); // 127.0.0.1
        this.redir = b4;
        args[1] = b4;
        args[2] = ptr(16);
      } else if (fam === 10) {
        // skip if already ::ffff:127.x
        var o = new Uint8Array(sa.add(8).readByteArray(16));
        if (o[10] === 0xff && o[11] === 0xff && o[12] === 0x7f) return;
        var b6 = Memory.alloc(28);
        b6.writeU16(10);
        b6.writeU16(PORT_BE);
        b6.writeU32(0); // flowinfo
        var addr = new Uint8Array([0,0,0,0,0,0,0,0,0,0,0xff,0xff,0x7f,0,0,1]);
        b6.add(8).writeByteArray(addr.buffer);
        b6.add(24).writeU32(0); // scope
        this.redir = b6;
        args[1] = b6;
        args[2] = ptr(28);
      } else {
        return;
      }
      this.did = true;
    } catch (e) {}
  },
  onLeave: function (rv) {
    if (this.did && rv.toInt32() !== 0) {
      console.log("[redir-fail] fd=" + this.fd + " fam=" + this.fam + " errno=" + errnoVal());
    }
  }
});
console.log("[+] connect redirect installed (v4+v6)");
