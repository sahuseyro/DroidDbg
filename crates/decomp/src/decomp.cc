// A C interface to the Ghidra decompiler for a process whose memory is
// read through a callback.

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <vector>

#include "libdecomp.hh"
#include "sleigh_arch.hh"

using namespace ghidra;

extern "C" {
// Fills `buf` with `size` bytes of the target's memory at `addr` and
// returns how many could be read.
typedef int (*ddbg_read_fn)(void *ctx, uint64_t addr, uint8_t *buf, int size);
// Writes the name of the function at `addr` into `buf` and returns its
// length, or 0 when it has none.
typedef int (*ddbg_name_fn)(void *ctx, uint64_t addr, char *buf, int cap);
// Returns 0 when the function at `addr` never returns to its caller.
typedef int (*ddbg_returns_fn)(void *ctx, uint64_t addr);
}

namespace {

class CallbackImage : public LoadImage {
 public:
  ddbg_read_fn read = nullptr;
  void *ctx = nullptr;
  CallbackImage() : LoadImage("droiddbg") {}
  void loadFill(uint1 *ptr, int4 size, const Address &addr) override {
    int got = read ? read(ctx, addr.getOffset(), ptr, size) : 0;
    if (got < 0) got = 0;
    if (got < size) {
      if (got == 0) {
        std::ostringstream s;
        s << "cannot read memory at 0x" << std::hex << addr.getOffset();
        throw DataUnavailError(s.str());
      }
      memset(ptr + got, 0, size - got);
    }
  }
  string getArchType(void) const override { return "droiddbg"; }
  void adjustVma(long) override {}
};

class ProcessArchitecture : public SleighArchitecture {
 public:
  CallbackImage *image = nullptr;
  ProcessArchitecture(const string &target, ostream *errs)
      : SleighArchitecture("process", target, errs) {}

 protected:
  void buildLoader(DocumentStorage &) override {
    collectSpecFiles(*errorstream);
    image = new CallbackImage();
    loader = image;
  }
  void resolveArchitecture(void) override {
    archid = getTarget();
    SleighArchitecture::resolveArchitecture();
  }
  // The names Ghidra's own listing uses, in place of int4 and xunknown8.
  void buildCoreTypes(DocumentStorage &) override {
    types->setCoreType("void", 1, TYPE_VOID, false);
    types->setCoreType("bool", 1, TYPE_BOOL, false);
    types->setCoreType("byte", 1, TYPE_UINT, false);
    types->setCoreType("ushort", 2, TYPE_UINT, false);
    types->setCoreType("uint", 4, TYPE_UINT, false);
    types->setCoreType("ulong", 8, TYPE_UINT, false);
    types->setCoreType("sbyte", 1, TYPE_INT, false);
    types->setCoreType("short", 2, TYPE_INT, false);
    types->setCoreType("int", 4, TYPE_INT, false);
    types->setCoreType("long", 8, TYPE_INT, false);
    types->setCoreType("float", 4, TYPE_FLOAT, false);
    types->setCoreType("double", 8, TYPE_FLOAT, false);
    types->setCoreType("float10", 10, TYPE_FLOAT, false);
    types->setCoreType("float16", 16, TYPE_FLOAT, false);
    types->setCoreType("undefined", 1, TYPE_UNKNOWN, false);
    types->setCoreType("undefined2", 2, TYPE_UNKNOWN, false);
    types->setCoreType("undefined4", 4, TYPE_UNKNOWN, false);
    types->setCoreType("undefined8", 8, TYPE_UNKNOWN, false);
    types->setCoreType("code", 1, TYPE_CODE, false);
    types->setCoreType("char", 1, TYPE_INT, true);
    types->setCoreType("wchar16", 2, TYPE_INT, true);
    types->setCoreType("wchar32", 4, TYPE_INT, true);
    types->cacheCoreTypes();
  }
};

std::once_flag started;

char *copy(const std::string &text) {
  char *out = static_cast<char *>(malloc(text.size() + 1));
  if (out) memcpy(out, text.c_str(), text.size() + 1);
  return out;
}

// What is declared about types and well-known functions, read once.
struct Declarations {
  // Type definitions, in the order they were given.
  std::vector<std::string> types;
  // The declaration of each function, by its name.
  std::map<std::string, std::string> functions;
};

// Sorts the lines of `text`, one C declaration each, into `Declarations`.
// A function's line starts with `extern` and names it before the first `(`.
const Declarations &declarations(const char *text) {
  static Declarations parsed;
  static std::once_flag once;
  std::call_once(once, [&] {
    std::istringstream lines(text ? text : "");
    std::string line;
    while (std::getline(lines, line)) {
      if (line.compare(0, 8, "typedef ") == 0) {
        parsed.types.push_back(line);
      } else if (line.compare(0, 7, "extern ") == 0) {
        size_t end = line.find('(');
        if (end == std::string::npos) continue;
        size_t start = end;
        while (start > 0 && (isalnum(static_cast<unsigned char>(line[start - 1])) || line[start - 1] == '_')) --start;
        parsed.functions[line.substr(start, end - start)] = line;
      }
    }
  });
  return parsed;
}

// Tells the decompiler one declaration. One it cannot use is left out:
// the function it is about is then read without it, as any other.
void declare(Architecture &arch, const std::string &line) {
  try {
    std::istringstream s(line);
    parse_C(&arch, s);
  } catch (const LowlevelError &) {
  } catch (const DecoderError &) {
  }
}

std::string decompile(const char *specdir, const char *language, uint64_t entry,
                      const uint64_t *constant, int ranges, const char *declared,
                      ddbg_read_fn read, ddbg_name_fn name, ddbg_returns_fn returns, void *ctx) {
  std::call_once(started, [&] {
    std::vector<std::string> paths{specdir};
    startDecompilerLibrary(paths);
  });

  std::ostringstream errors;
  ProcessArchitecture arch(language, &errors);
  DocumentStorage store;
  arch.init(store);
  arch.image->read = read;
  arch.image->ctx = ctx;

  // What is loaded from memory that cannot change is a constant: this is
  // how a call through a table of addresses gets the name of what it calls.
  arch.readonlypropagate = true;
  for (int i = 0; i < ranges; ++i) {
    Range range(arch.getDefaultDataSpace(), constant[2 * i], constant[2 * i + 1]);
    arch.symboltab->setPropertyRange(Varnode::readonly, range);
  }

  auto named = [&](uint64_t addr, const char *fallback) {
    char buf[512];
    int len = name ? name(ctx, addr, buf, sizeof buf - 1) : 0;
    if (len <= 0) return std::string(fallback);
    std::string text(buf, len);
    // A name is printed as it is, so it must stay in one piece on its line.
    for (char &c : text) {
      if (isspace(static_cast<unsigned char>(c)) || iscntrl(static_cast<unsigned char>(c))) c = '_';
    }
    return text;
  };

  const Declarations &known = declarations(declared);
  for (const std::string &type : known.types) declare(arch, type);

  // Makes the function at `addr` known: by its name, or as Ghidra would
  // call one without, with what is known of how it is called and whether
  // it ever comes back.
  Scope *global = arch.symboltab->getGlobalScope();
  auto add = [&](const Address &addr) {
    std::ostringstream fallback;
    fallback << "FUN_" << std::hex << addr.getOffset();
    std::string text = named(addr.getOffset(), fallback.str().c_str());
    Funcdata *made = global->addFunction(addr, text)->getFunction();
    auto found = known.functions.find(text);
    if (found != known.functions.end()) declare(arch, found->second);
    if (returns && !returns(ctx, addr.getOffset())) made->getFuncProto().setNoReturn(true);
    return made;
  };

  Address at(arch.getDefaultCodeSpace(), entry);
  Funcdata *fd = add(at);
  // Whether it returns shows in its own code.
  fd->getFuncProto().setNoReturn(false);

  Action *action = arch.allacts.getCurrent();
  action->reset(*fd);
  action->perform(*fd);

  // Make known what it calls, then decompile again with that knowledge.
  bool added = false;
  for (int4 i = 0; i < fd->numCalls(); ++i) {
    FuncCallSpecs *call = fd->getCallSpecs(i);
    Address callee = call->getEntryAddress();
    if (callee.isInvalid()) {
      // A call through a pointer that turned out to be a constant.
      const Varnode *through = call->getOp()->getIn(0);
      if (!through->isConstant()) continue;
      callee = Address(arch.getDefaultCodeSpace(), through->getOffset());
    }
    if (callee.getSpace() != arch.getDefaultCodeSpace()) continue;
    if (global->queryFunction(callee) != nullptr) continue;
    add(callee);
    added = true;
  }
  if (added) {
    arch.clearAnalysis(fd);
    action->reset(*fd);
    action->perform(*fd);
  }

  std::ostringstream out;
  arch.print->setOutputStream(&out);
  arch.print->docFunction(fd);
  return out.str();
}

}  // namespace

extern "C" {

// Decompiles the function at `entry`. `constant` holds `ranges` pairs of
// first and last address of memory that does not change. `declared` holds C
// declarations of types and well-known functions, one to a line; the one
// given first is used from then on. Returns 0 and the C text in `*out`, or
// 1 and what went wrong in `*out`. Either is freed with ddbg_free. Not safe
// to call from two threads at once.
int ddbg_decompile(const char *specdir, const char *language, uint64_t entry,
                   const uint64_t *constant, int ranges, const char *declared,
                   ddbg_read_fn read, ddbg_name_fn name, ddbg_returns_fn returns,
                   void *ctx, char **out) {
  try {
    *out = copy(
        decompile(specdir, language, entry, constant, ranges, declared, read, name, returns, ctx));
    return 0;
  } catch (const LowlevelError &e) {
    *out = copy(e.explain);
  } catch (const DecoderError &e) {
    *out = copy(e.explain);
  } catch (const std::exception &e) {
    *out = copy(e.what());
  } catch (...) {
    *out = copy("the decompiler failed");
  }
  return 1;
}

void ddbg_free(char *text) { free(text); }

}  // extern "C"
