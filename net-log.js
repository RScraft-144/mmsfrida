// Log DNS + connect destinations (and keep CA redirect loaded separately)
var connect = Module.findGlobalExportByName("connect");
Interceptor.attach(connect, {
  onEnter: function (args) {
    try {
      var sa = args[1];
      var fam = sa.readU16();
      var port = (sa.add(2).readU8() << 8) | sa.add(3).readU8();
      var host = "";
      if (fam === 2) {
        var b = sa.add(4).readByteArray(4);
        host = new Uint8Array(b).join(".");
      } else if (fam === 10) {
        var b = sa.add(8).readByteArray(16);
        var u = new Uint8Array(b); var parts = [];
        for (var i = 0; i < 16; i += 2) parts.push(((u[i] << 8) | u[i+1]).toString(16));
        host = parts.join(":");
      } else { return; }
      console.log("[connect] " + host + ":" + port + " fam=" + fam);
    } catch (e) {}
  }
});
var gai = Module.findGlobalExportByName("getaddrinfo");
Interceptor.attach(gai, {
  onEnter: function (args) {
    try { console.log("[dns] " + args[0].readCString()); } catch (e) {}
  }
});
console.log("[+] net logger installed");
