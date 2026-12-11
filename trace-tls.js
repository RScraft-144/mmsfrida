// Redirect :443 to 127.0.0.1:8001 and trace what those sockets send.
var connect = Module.findGlobalExportByName("connect");
var redirFds = {};
Interceptor.attach(connect, {
  onEnter: function (args) {
    this.fd = args[0].toInt32();
    this.orig = "";
    try {
      var sa = args[1];
      var fam = sa.readU16();
      var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
      if (fam === 2) {
        var b = new Uint8Array(sa.add(4).readByteArray(4));
        this.orig = b.join(".") + ":" + port;
      } else if (fam === 10) {
        this.orig = "v6:" + port;
        if (port !== 443) return;
      }
      if (port !== 443) return;
      var buf = Memory.alloc(16);
      buf.writeU16(2);
      buf.writeU16(0x1f41);
      buf.writeU32(0x0100007f);
      this.redir = buf;
      args[1] = buf;
      args[2] = ptr(16);
      this.did = true;
    } catch (e) {}
  },
  onLeave: function (rv) {
    if (this.did) {
      console.log("[connect " + this.fd + "] " + this.orig + " -> 127.0.0.1:8001 ret=" + rv + " errno=" + (rv.toInt32() === 0 ? 0 : -1));
      if (rv.toInt32() === 0) redirFds[this.fd] = true;
    }
  }
});
["send", "write", "sendto", "writev"].forEach(function (name) {
  var a = Module.findGlobalExportByName(name);
  if (!a) return;
  Interceptor.attach(a, {
    onEnter: function (args) {
      try {
        var fd = args[0].toInt32();
        if (!redirFds[fd]) return;
        var n = args[2].toInt32();
        var p = args[1];
        var len = Math.min(n, 16);
        var hex = "";
        try { hex = new Uint8Array(p.readByteArray(len)).reduce(function (s, b) { return s + b.toString(16).padStart(2, "0"); }, ""); } catch (e) {}
        console.log("[send " + name + " fd=" + fd + "] len=" + n + " " + hex);
        delete redirFds[fd];
      } catch (e) {}
    }
  });
});
console.log("[+] trace installed");
