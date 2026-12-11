function logOpen(name) {
  try {
    var f = Module.findGlobalExportByName(name);
    if (!f) { console.log("[!] no " + name); return; }
    Interceptor.attach(f, {
      onEnter: function (args) {
        var p = null;
        try { p = args[0].readCString(); } catch (e) {}
        var d = null;
        try { d = args[1].readCString(); } catch (e) {}
        if ((p && (p.indexOf("cacert") >= 0 || p.indexOf("cert") >= 0)) ||
            (d && (d.indexOf("cacert") >= 0 || d.indexOf("cert") >= 0))) {
          console.log("[open] " + name + " dirfd=" + args[0] + " path=" + p + " | " + d);
        }
      }
    });
  } catch (e) { console.log("[!] " + name + " " + e); }
}
logOpen("openat");
logOpen("open");
logOpen("fopen");
console.log("[+] CA open logger installed");
