var socketFn = new NativeFunction(Module.findGlobalExportByName("socket"), "int", ["int", "int", "int"]);
var connectFn = new NativeFunction(Module.findGlobalExportByName("connect"), "int", ["int", "pointer", "int"]);
var closeFn = new NativeFunction(Module.findGlobalExportByName("close"), "int", ["int"]);
var getsockoptFn = new NativeFunction(Module.findGlobalExportByName("getsockopt"), "int", ["int", "int", "int", "pointer", "pointer"]);
var errnoFn = Module.findGlobalExportByName("__errno");

function err() {
  try { return errnoFn().readS32(); } catch (e) {}
  try { return errnoFn().toInt32(); } catch (e) {}
  return -1;
}
function test(port) {
  var fd = socketFn(2, 1, 0); // AF_INET, SOCK_STREAM
  var sa = Memory.alloc(16);
  sa.writeU16(2);
  sa.writeU16((port === 8000 ? 0x401f : 0x411f));
  sa.writeU32(0x0100007f);
  var r = connectFn(fd, sa, 16);
  var e = err();
  var so = Memory.alloc(4);
  var sl = Memory.alloc(4);
  sl.writeU32(4);
  getsockoptFn(fd, 1, 4, so, sl);
  console.log("[test " + port + "] fd=" + fd + " ret=" + r + " errno=" + e + " SO_ERROR=" + so.readS32());
  closeFn(fd);
}
test(8000);
test(8001);
console.log("[+] test done");
