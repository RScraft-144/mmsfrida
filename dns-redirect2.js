// Rewrite DNS results for MediaMarkt hosts to loopback:8001, across libc/android resolvers.
var PORT_BE = 0x411f;

function interesting(name) {
  if (!name) return false;
  name = name.toLowerCase();
  return name.indexOf("mediamarkt") >= 0;
}
function rewriteList(resPtr) {
  try {
    var p = resPtr.readPointer();
    var n = 0;
    while (!p.isNull() && n < 16) {
      var fam = p.add(4).readU16();
      var alen = p.add(16).readU32();
      var addr = p.add(24).readPointer();
      if (!addr.isNull()) {
        var before = "";
        try { before = new Uint8Array(addr.readByteArray(8)).join("."); } catch (e) {}
        if (fam === 2) {
          addr.writeU16(2); addr.writeU16(PORT_BE); addr.writeU32(0x0100007f);
          p.add(16).writeU32(16);
        } else if (fam === 10) {
          addr.writeU16(10); addr.writeU16(PORT_BE); addr.writeU32(0);
          addr.add(8).writeByteArray(new Uint8Array([0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]).buffer);
          addr.add(24).writeU32(0);
          p.add(16).writeU32(28);
        }
        console.log("[rewrite] fam=" + fam + " alen=" + alen + " before=" + before);
      }
      p = p.add(40).readPointer();
      n++;
    }
  } catch (e) { console.log("[rewrite-err] " + e); }
}
function hook(name, resIdx) {
  var a = Module.findGlobalExportByName(name);
  if (!a) { console.log("[!] no " + name); return; }
  Interceptor.attach(a, {
    onEnter: function (args) {
      try { this.name = args[0].readCString(); } catch (e) { this.name = null; }
      this.resPtr = args[resIdx];
      this.want = interesting(this.name);
    },
    onLeave: function (rv) {
      if (this.want && rv.toInt32() === 0) {
        console.log("[resolver] " + name + " " + this.name);
        rewriteList(this.resPtr);
      }
    }
  });
  console.log("[+] hooked " + name);
}
hook("getaddrinfo", 3);
hook("android_getaddrinfofornet", 5);
hook("android_getaddrinfofornetcontext", 4);
