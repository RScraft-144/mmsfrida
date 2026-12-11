function readlinkFd(fd) {
  try {
    var readlink = new NativeFunction(Module.findGlobalExportByName("readlink"), "long", ["pointer", "pointer", "ulong"]);
    var buf = Memory.alloc(512);
    var n = readlink(Memory.allocUtf8String("/proc/self/fd/" + fd), buf, 511);
    if (n > 0) return buf.readCString();
  } catch (e) {}
  return "?";
}

function hook(name, pathIdx) {
  var a = Module.findGlobalExportByName(name);
  if (!a) { console.log("[!] no " + name); return; }
  Interceptor.attach(a, {
    onEnter: function (args) {
      try {
        var p = null;
        if (pathIdx === "fp") p = args[0].readCString();
        else if (pathIdx === "at") p = args[1].readCString();
        else p = args[0].readCString();
        var dir = "";
        if (pathIdx === "at") dir = readlinkFd(args[0].toInt32()) + " | ";
        if (p && (p.indexOf("cacert") >= 0 || p.indexOf("/apex/") >= 0 || p.indexOf(".0") >= 0 || p.indexOf(".pem") >= 0)) {
          console.log("[" + name + "] " + dir + p);
        }
      } catch (e) {}
    }
  });
}
hook("open", "p");
hook("openat", "at");
hook("fopen", "fp");
hook("stat", "p");
hook("lstat", "p");
hook("access", "p");
hook("faccessat", "at");
console.log("[+] file logger installed");
