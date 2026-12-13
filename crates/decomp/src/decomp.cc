// A C interface to the Ghidra decompiler for a process whose memory is
// read through a callback.

#include <cctype>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <algorithm>
#include <map>
#include <memory>
#include <mutex>
#include <set>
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
// Returns 1 when a function starts at exactly `addr`. Also the shape of the
// question whether the function at `addr` is the C function of its name.
typedef int (*ddbg_starts_fn)(void *ctx, uint64_t addr);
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

// Reaches what a calling convention says calls do to registers, which it
// keeps to itself and takes from the processor description alone. Naming a
// private member is allowed where a template is instantiated by hand, and
// that hands the name on to effects().
typedef std::vector<EffectRecord> ProtoModel::*EffectList;
EffectList effects(void);
template <EffectList list>
struct Reach {
  friend EffectList effects(void) { return list; }
};
template struct Reach<&ProtoModel::effectlist>;

class ProcessArchitecture : public SleighArchitecture {
 public:
  CallbackImage *image = nullptr;
  ProcessArchitecture(const string &target, ostream *errs)
      : SleighArchitecture("process", target, errs) {}

  // Has every calling convention leave `kept` as it was: a register code
  // keeps for one thing is not one the functions it calls change.
  void keep(const VarnodeData &kept) {
    const Address addr(kept.space, kept.offset);
    for (auto &model : protoModels) {
      if (model.second->hasEffect(addr, kept.size) == EffectRecord::unaffected) continue;
      std::vector<EffectRecord> &list = model.second->*effects();
      list.push_back(EffectRecord(kept, EffectRecord::unaffected));
      std::sort(list.begin(), list.end(), EffectRecord::compareByAddress);
    }
  }

  // How the kernel of an AArch64 machine is called: up to six arguments in
  // x0 to x5, the answer in x0, and every other register left as it was.
  void addKernelCalls(void) {
    if (hasModel("syscall")) return;
    std::ostringstream xml;
    const char *word = "<pentry minsize=\"1\" maxsize=\"8\" extension=\"zero\"><register name=\"x";
    xml << "<prototype name=\"syscall\" extrapop=\"0\" stackshift=\"0\"><input>";
    for (int i = 0; i < 6; ++i) xml << word << i << "\"/></pentry>";
    xml << "</input><output>" << word << "0\"/></pentry></output><unaffected>";
    for (int i = 1; i <= 30; ++i) xml << "<register name=\"x" << i << "\"/>";
    xml << "<register name=\"sp\"/></unaffected></prototype>";
    std::istringstream text(xml.str());
    XmlDecode decoder(this);
    decoder.ingestStream(text);
    decodeProto(decoder);
  }

  // The same for a 32-bit ARM machine: arguments in r0 to r5, the answer
  // in r0.
  void addNarrowKernelCalls(void) {
    if (hasModel("syscall")) return;
    std::ostringstream xml;
    const char *word = "<pentry minsize=\"1\" maxsize=\"4\" extension=\"zero\"><register name=\"r";
    xml << "<prototype name=\"syscall\" extrapop=\"0\" stackshift=\"0\"><input>";
    for (int i = 0; i < 6; ++i) xml << word << i << "\"/></pentry>";
    xml << "</input><output>" << word << "0\"/></pentry></output><unaffected>";
    for (int i = 1; i <= 12; ++i) xml << "<register name=\"r" << i << "\"/>";
    xml << "<register name=\"sp\"/><register name=\"lr\"/></unaffected></prototype>";
    std::istringstream text(xml.str());
    XmlDecode decoder(this);
    decoder.ingestStream(text);
    decodeProto(decoder);
  }

  // Whether the code is for a 32-bit processor, on which C's `long` is as
  // wide as its `int`.
  bool narrow(void) const { return getTarget().compare(0, 4, "ARM:") == 0; }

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
    // Where `long` is no wider than `int` it is declared as another name
    // for it, and what is eight bytes wide goes by the name C has for that.
    types->setCoreType(narrow() ? "ulonglong" : "ulong", 8, TYPE_UINT, false);
    types->setCoreType("sbyte", 1, TYPE_INT, false);
    types->setCoreType("short", 2, TYPE_INT, false);
    types->setCoreType("int", 4, TYPE_INT, false);
    types->setCoreType(narrow() ? "longlong" : "long", 8, TYPE_INT, false);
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
// A function's line starts with `extern` and names it before the first `(`,
// a C++ function with what it belongs to in front. A `struct` runs from the
// line that opens it to the one that closes it.
const Declarations &declarations(const char *text) {
  static Declarations parsed;
  static std::once_flag once;
  std::call_once(once, [&] {
    std::istringstream lines(text ? text : "");
    std::string line;
    while (std::getline(lines, line)) {
      if (line.compare(0, 8, "typedef ") == 0) {
        parsed.types.push_back(line);
      } else if (line.compare(0, 7, "struct ") == 0) {
        std::string whole = line;
        while (line.compare(0, 1, "}") != 0 && std::getline(lines, line)) whole += "\n" + line;
        parsed.types.push_back(whole);
      } else if (line.compare(0, 7, "extern ") == 0) {
        size_t end = line.find('(');
        if (end == std::string::npos) continue;
        size_t start = end;
        auto in_name = [](unsigned char c) { return isalnum(c) || c == '_' || c == ':'; };
        while (start > 0 && in_name(line[start - 1])) --start;
        parsed.functions[line.substr(start, end - start)] = line;
      }
    }
  });
  return parsed;
}

// What a function declared in C++ is called in a declaration handed to the
// decompiler, which reads C: the declaration is for one function alone.
const char *const DECLARED_AS = "declared";

// Whether `name` is one only a C++ function can have.
bool named_in_cpp(const std::string &name) { return name.find("::") != std::string::npos; }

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

// How many instructions are walked to find what a function calls.
const size_t MAX_WALKED = 20000;

// One thing an instruction does to where the processor goes next.
struct Step {
  OpCode code;
  // Whether it names the address it goes to, and that address.
  bool known;
  uint64_t to;
};

// Collects the steps of an instruction from what it is translated to.
class Steps : public PcodeEmit {
 public:
  AddrSpace *code = nullptr;
  std::vector<Step> taken;
  void dump(const Address &, OpCode opc, VarnodeData *, VarnodeData *vars, int4 isize) override {
    switch (opc) {
      case CPUI_BRANCH:
      case CPUI_CBRANCH:
      case CPUI_CALL: {
        // One that stays within the instruction is no step out of it.
        bool out = isize > 0 && vars[0].space == code;
        if (out || opc == CPUI_CALL) taken.push_back({opc, out, out ? vars[0].offset : 0});
        break;
      }
      case CPUI_BRANCHIND:
      case CPUI_CALLIND:
      case CPUI_RETURN:
        taken.push_back({opc, false, 0});
        break;
      default:
        break;
    }
  }
};

// How many times a function is decompiled over for what came to light.
const int MAX_PASSES = 4;
// How far apart the stand-ins for two system calls are.
const uint64_t SYSCALL_STEP = 4;
// One past the highest number a system call is taken to have.
const uint64_t SYSCALL_COUNT = 0x1000;

// Whether `vn` is worked out from an address among the stand-ins for system
// calls: a call to one whose number could not be told.
bool from_syscalls(const Varnode *vn, uint64_t syscalls, int depth) {
  if (vn->isConstant()) {
    return vn->getOffset() >= syscalls && vn->getOffset() - syscalls < SYSCALL_COUNT * SYSCALL_STEP;
  }
  if (depth == 0 || !vn->isWritten()) return false;
  const PcodeOp *op = vn->getDef();
  for (int4 i = 0; i < op->numInput(); ++i) {
    if (from_syscalls(op->getIn(i), syscalls, depth - 1)) return true;
  }
  return false;
}

// Decompiles the function at `entry`. With `syscalls` not 0, a system call
// is read as a call to the function at that address plus SYSCALL_STEP times
// its number; `*unnumbered` is then set when the number of one could not be
// told, which leaves such a call unreadable.
std::string decompile(const char *specdir, const char *language, int thumb, uint64_t entry,
                      const uint64_t *constant, int ranges, const char *declared,
                      const char *held, uint64_t syscalls, bool *unnumbered,
                      ddbg_read_fn read, ddbg_name_fn name, ddbg_returns_fn returns,
                      ddbg_starts_fn starts, ddbg_starts_fn named_in_c, void *ctx) {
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

  const bool arm = std::string(language).compare(0, 7, "AARCH64") == 0;
  const bool narrow = arch.narrow();
  if (narrow) {
    // Which of its two instruction sets a 32-bit ARM function is in is
    // not in its code. A change of set at a jump or call that names where
    // it goes is followed from there by the processor description itself.
    // The description itself says ARM for all of memory, which is what a
    // default would not be seen behind.
    AddrSpace *code = arch.getDefaultCodeSpace();
    arch.context->setVariableRegion("TMode", Address(code, 0), Address(code, code->getHighest()),
                                    thumb ? 1 : 0);
  }
  if (syscalls != 0 && narrow) {
    arch.addNarrowKernelCalls();
    std::ostringstream code;
    code << "local dest:4 = 0x" << std::hex << syscalls << " + r7 * " << std::dec << SYSCALL_STEP
         << "; call [dest];";
    std::vector<std::string> inputs{"imm"};
    arch.userops.manualCallOtherFixup("software_interrupt", "", inputs, code.str(), &arch);
  } else if (syscalls != 0) {
    // The kernel is asked by number, in a register: a call to whatever
    // stands at the place that number gives says the same, and is one the
    // decompiler can name and follow the arguments of.
    if (arm) arch.addKernelCalls();
    std::ostringstream code;
    code << "local dest:8 = 0x" << std::hex << syscalls << " + zext(" << (arm ? "w8" : "EAX")
         << ") * " << std::dec << SYSCALL_STEP << "; ";
    // Where a call leaves the address to come back to, this one must too.
    if (!arm) code << "RSP = RSP - 8; ";
    code << "call [dest];";
    std::vector<std::string> inputs;
    if (arm) inputs.push_back("imm");
    arch.userops.manualCallOtherFixup(arm ? "CallSupervisor" : "syscall", "", inputs, code.str(), &arch);
  }
  auto is_syscall = [&](uint64_t addr) {
    return syscalls != 0 && addr >= syscalls && addr - syscalls < SYSCALL_COUNT * SYSCALL_STEP;
  };

  // What is loaded from memory that cannot change is a constant: this is
  // how a call through a table of addresses gets the name of what it calls.
  arch.readonlypropagate = true;
  for (int i = 0; i < ranges; ++i) {
    Range range(arch.getDefaultDataSpace(), constant[2 * i], constant[2 * i + 1]);
    arch.symboltab->setPropertyRange(Varnode::readonly, range);
  }

  // A register the code never sets, and expects a known thing in, is that
  // thing from the function's first instruction on.
  std::istringstream registers(held ? held : "");
  std::string holder;
  uint64_t value;
  // What the processor description says of registers there stays said.
  const Address first(arch.getDefaultCodeSpace(), entry);
  TrackedSet on_entry = arch.context->getTrackedSet(first);
  while (registers >> holder >> std::hex >> value) {
    TrackedContext one;
    one.loc = arch.translate->getRegister(holder);
    one.val = value;
    on_entry.push_back(one);
    arch.keep(one.loc);
  }
  arch.context->createSet(first, first + 1) = on_entry;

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
  if (narrow) {
    declare(arch, "typedef int long;");
    declare(arch, "typedef uint ulong;");
  } else {
    // And where it is as wide as anything gets, what C calls `long long`
    // is another name for it, so that one declaration serves both.
    declare(arch, "typedef long longlong;");
    declare(arch, "typedef ulong ulonglong;");
  }
  for (const std::string &type : known.types) declare(arch, type);

  // Makes the function at `addr` known: by its name, or as Ghidra would
  // call one without, with what is known of how it is called and whether
  // it ever comes back.
  Scope *global = arch.symboltab->getGlobalScope();
  auto add = [&](const Address &addr) {
    std::ostringstream fallback;
    fallback << "FUN_" << std::hex << addr.getOffset();
    std::string text = named(addr.getOffset(), fallback.str().c_str());
    const bool kernel = is_syscall(addr.getOffset());
    auto found = known.functions.find(text);
    // A name alone does not make it the C function declared under it.
    // One declared with what it belongs to in C++ is known by all of that.
    const bool cpp = found != known.functions.end() && named_in_cpp(text);
    if (!kernel && !cpp && named_in_c && !named_in_c(ctx, addr.getOffset())) found = known.functions.end();
    if (kernel) {
      // What the kernel does goes by a name of its own: the C function
      // that asks for it is most often called the same. Where no
      // declaration is its own, the C function's holds for it too.
      text = "sys_" + text;
      auto own = known.functions.find(text);
      if (own != known.functions.end()) found = own;
    }
    Funcdata *made = global->addFunction(addr, text)->getFunction();
    if (cpp) {
      std::string line = found->second;
      size_t end = line.find('(');
      line.replace(end - text.size(), text.size(), DECLARED_AS);
      try {
        std::istringstream s(line);
        PrototypePieces pieces;
        parse_protopieces(pieces, s, &arch);
        pieces.name = text;
        made->getFuncProto().setPieces(pieces);
      } catch (const LowlevelError &) {
      } catch (const DecoderError &) {
      }
    } else if (found != known.functions.end()) {
      std::string line = found->second;
      if (kernel) {
        size_t end = line.find('(');
        size_t start = end - found->first.size();
        line.replace(start, found->first.size(), text);
        // The kernel answers in a whole register, whatever narrower type
        // the C function hands on: code that tells an error from an answer
        // looks at all of it.
        std::string answer = line.substr(7, start - 7);
        if (answer.find('*') == std::string::npos && answer != "void ") line.replace(7, start - 7, "long ");
        // It has no way to take more or fewer arguments from call to call:
        // where the C function does, it passes on one more.
        size_t more = line.find("...");
        if (more != std::string::npos) line.replace(more, 3, "long arg");
        // And it takes them in registers of its own choosing.
        if (arch.hasModel("syscall")) line.insert(7, "syscall ");
      }
      declare(arch, line);
    } else if (kernel && arch.hasModel("syscall")) {
      made->getFuncProto().setModel(arch.getModel("syscall"));
      made->getFuncProto().setModelLock(true);
    }
    if (returns && !returns(ctx, addr.getOffset())) made->getFuncProto().setNoReturn(true);
    return made;
  };

  Address at(arch.getDefaultCodeSpace(), entry);
  Funcdata *fd = add(at);
  // Whether it returns shows in its own code.
  fd->getFuncProto().setNoReturn(false);

  // Where the function hands on to another by jumping to its start.
  std::set<uint64_t> handed_on;

  // Walk the function's instructions before decompiling it, to know what
  // it calls and where it ends. The decompiler follows every jump: one to
  // the start of another function leads it into that function, from there
  // into the next one jumped to, and so through much of a library.
  {
    Steps steps;
    steps.code = arch.getDefaultCodeSpace();
    std::set<uint64_t> seen;
    std::vector<uint64_t> todo{entry};
    std::vector<uint64_t> calls;
    while (!todo.empty() && seen.size() < MAX_WALKED) {
      uint64_t pc = todo.back();
      todo.pop_back();
      while (seen.insert(pc).second && seen.size() < MAX_WALKED) {
        steps.taken.clear();
        int4 length;
        try {
          length = arch.translate->oneInstruction(steps, Address(steps.code, pc));
        } catch (const LowlevelError &) {
          break;
        }
        bool on = true;
        int jumps = 0;
        for (const Step &step : steps.taken) {
          if (step.code == CPUI_CALL) {
            if (step.known) {
              calls.push_back(step.to);
              on = !returns || returns(ctx, step.to);
            }
            continue;
          }
          if (step.code == CPUI_CALLIND) continue;
          ++jumps;
          // Whatever the instruction does last says whether the next runs.
          on = step.code == CPUI_CBRANCH;
        }
        for (const Step &step : steps.taken) {
          if (!step.known || step.code == CPUI_CALL || step.code == CPUI_CALLIND) continue;
          bool elsewhere = step.to != entry && starts && starts(ctx, step.to);
          if (elsewhere && jumps == 1 && step.code == CPUI_BRANCH) {
            calls.push_back(step.to);
            handed_on.insert(pc);
          } else {
            todo.push_back(step.to);
          }
        }
        if (!on) break;
        pc += length;
      }
    }
    for (uint64_t callee : calls) {
      Address target(steps.code, callee);
      if (global->queryFunction(target) == nullptr) add(target);
    }
    for (uint64_t from : handed_on) {
      fd->getOverride().insertFlowOverride(Address(steps.code, from), "callreturn");
    }
  }

  Action *action = arch.allacts.getCurrent();
  action->reset(*fd);
  action->perform(*fd);

  // A function Java calls by its name is handed the environment first,
  // whatever else it takes: read again knowing that, the calls it makes of
  // the runtime through it go by their names.
  FuncProto &proto = fd->getFuncProto();
  const VarnodeData &first_taken = arch.translate->getRegister(narrow ? "r0" : arm ? "x0" : "RDI");
  if (fd->getName().compare(0, 5, "Java_") == 0 && !proto.isInputLocked() && proto.numParams() > 0 &&
      proto.getParam(0)->getAddress() == first_taken.getAddr()) {
    try {
      std::istringstream s("JNIEnv *env");
      PrototypePieces pieces;
      proto.getPieces(pieces);
      pieces.intypes[0] = parse_type(s, pieces.innames[0], &arch);
      proto.setPieces(pieces);
      // What it answers with is still for the decompiler to tell.
      proto.setOutputLock(false);
      arch.clearAnalysis(fd);
      action->reset(*fd);
      action->perform(*fd);
    } catch (const LowlevelError &) {
    } catch (const DecoderError &) {
    }
  }

  // Make known what it calls, then decompile again with that knowledge.
  // What is learnt changes what the function is taken to be made of, so
  // that more may come to light: go on while it does.
  for (int pass = 0; pass < MAX_PASSES; ++pass) {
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

    // A function that ends by jumping to the start of another hands on to
    // it: a call whose answer is its own. Read as a jump, the other's code
    // passes for more of this function. What each instruction does to the
    // flow is counted first, since only a plain jump can be read so.
    std::map<uint64_t, std::pair<int, uint64_t>> jumps;
    auto look = [&](const PcodeOp *op) {
      OpCode code = op->code();
      if (code != CPUI_BRANCH && code != CPUI_CBRANCH && code != CPUI_BRANCHIND) return;
      std::pair<int, uint64_t> &seen = jumps[op->getAddr().getOffset()];
      const Address &to = op->getIn(0)->getAddr();
      // One that is not plain, or stays within its instruction, rules it out.
      bool plain = code == CPUI_BRANCH && to.getSpace() == arch.getDefaultCodeSpace();
      seen.first += plain ? 1 : 2;
      seen.second = to.getOffset();
    };
    for (auto op = fd->beginOpAlive(); op != fd->endOpAlive(); ++op) look(*op);
    for (auto op = fd->beginOpDead(); op != fd->endOpDead(); ++op) look(*op);
    for (const auto &jump : jumps) {
      uint64_t to = jump.second.second;
      if (jump.second.first != 1 || to == entry || handed_on.count(jump.first)) continue;
      if (!starts || !starts(ctx, to)) continue;
      Address target(arch.getDefaultCodeSpace(), to);
      if (global->queryFunction(target) == nullptr) add(target);
      fd->getOverride().insertFlowOverride(Address(arch.getDefaultCodeSpace(), jump.first), "callreturn");
      handed_on.insert(jump.first);
      added = true;
    }

    if (!added) break;
    arch.clearAnalysis(fd);
    action->reset(*fd);
    action->perform(*fd);
  }

  if (syscalls != 0) {
    for (int4 i = 0; i < fd->numCalls(); ++i) {
      FuncCallSpecs *call = fd->getCallSpecs(i);
      if (!call->getEntryAddress().isInvalid()) continue;
      const Varnode *through = call->getOp()->getIn(0);
      if (!through->isConstant() && from_syscalls(through, syscalls, 6)) *unnumbered = true;
    }
  }

  std::ostringstream out;
  arch.print->setOutputStream(&out);
  arch.print->docFunction(fd);
  return out.str();
}

// Bytes handed over with the address they sit at.
struct Bytes {
  const uint8_t *at;
  int len;
  uint64_t addr;
};

int read_bytes(void *ctx, uint64_t addr, uint8_t *buf, int size) {
  const Bytes *bytes = static_cast<const Bytes *>(ctx);
  if (addr < bytes->addr || addr - bytes->addr >= static_cast<uint64_t>(bytes->len)) return 0;
  const uint64_t offset = addr - bytes->addr;
  const int got = std::min<uint64_t>(size, bytes->len - offset);
  memcpy(buf, bytes->at + offset, got);
  return got;
}

// Keeps the one instruction it is given, as text.
class Line : public AssemblyEmit {
 public:
  std::string text;
  void dump(const Address &, const string &mnemonic, const string &body) override {
    text = body.empty() ? mnemonic : mnemonic + " " + body;
  }
};

// A processor description read once and asked for one instruction at a
// time, without the rest of the decompiler around it.
struct Reader {
  std::string file;
  CallbackImage image;
  std::unique_ptr<ContextInternal> context;
  std::unique_ptr<Sleigh> sleigh;
};

std::unique_ptr<Reader> reader;

// The instruction at the start of `bytes` as text, and how long it is.
int disassemble(const char *specdir, const char *slafile, int thumb, const Bytes &bytes,
                std::string &text) {
  std::call_once(started, [&] {
    std::vector<std::string> paths{specdir};
    startDecompilerLibrary(paths);
  });
  const std::string file = std::string(specdir) + "/" + slafile;
  std::unique_ptr<ContextInternal> context(new ContextInternal());
  DocumentStorage store;
  if (!reader || reader->file != file) {
    reader.reset();
    std::unique_ptr<Reader> made(new Reader());
    made->file = file;
    made->sleigh.reset(new Sleigh(&made->image, context.get()));
    std::ostringstream tag;
    tag << "<sleigh>";
    xml_escape(tag, file.c_str());
    tag << "</sleigh>";
    std::istringstream in(tag.str());
    store.registerTag(store.parseDocument(in)->getRoot());
    made->sleigh->initialize(store);
    reader = std::move(made);
  } else {
    // What was read before is forgotten: other code may be at the same
    // address now, and an instruction leaves word of itself for the next.
    reader->sleigh->reset(&reader->image, context.get());
    reader->sleigh->initialize(store);
  }
  reader->context = std::move(context);
  reader->image.read = read_bytes;
  reader->image.ctx = const_cast<Bytes *>(&bytes);
  if (std::string(slafile).compare(0, 3, "ARM") == 0)
    reader->context->setVariableDefault("TMode", thumb ? 1 : 0);
  Line line;
  AddrSpace *code = reader->sleigh->getDefaultCodeSpace();
  const int len = reader->sleigh->printAssembly(line, Address(code, bytes.addr));
  text = line.text;
  return len;
}

}  // namespace

extern "C" {

// Decompiles the function at `entry`. `constant` holds `ranges` pairs of
// first and last address of memory that does not change. `declared` holds C
// declarations of types and well-known functions, one to a line; the one
// given first is used from then on. `held` names registers whose value on
// entering the function is known, one to a line with that value in
// hexadecimal after it. A system call is read as a call to the
// function at `syscalls` plus four times its number, which `name` is then
// asked about as about any other; with 0, or where the number of one cannot
// be told, system calls are left as the processor's own operation. `thumb`
// says, for 32-bit ARM code, that the function is in Thumb. Returns 0
// and the C text in `*out`, or 1 and what went wrong in `*out`. Either is
// freed with ddbg_free. Not safe to call from two threads at once.
int ddbg_decompile(const char *specdir, const char *language, int thumb, uint64_t entry,
                   const uint64_t *constant, int ranges, const char *declared,
                   const char *held, uint64_t syscalls, ddbg_read_fn read, ddbg_name_fn name,
                   ddbg_returns_fn returns, ddbg_starts_fn starts, ddbg_starts_fn named_in_c,
                   void *ctx, char **out) {
  try {
    bool unnumbered = false;
    std::string text;
    try {
      text = decompile(specdir, language, thumb, entry, constant, ranges, declared, held, syscalls,
                       &unnumbered, read, name, returns, starts, named_in_c, ctx);
    } catch (const LowlevelError &) {
      // Read the plain way, a function says what is wrong with it.
      if (syscalls == 0) throw;
      unnumbered = true;
    }
    if (unnumbered) {
      text = decompile(specdir, language, thumb, entry, constant, ranges, declared, held, 0, &unnumbered,
                       read, name, returns, starts, named_in_c, ctx);
    }
    *out = copy(text);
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

// Reads the one instruction at the start of the `len` bytes at `bytes`,
// which sit at `addr`, by the processor description in the file `slafile`
// of `specdir`. Returns how many bytes long it is and its text in `*out`,
// to be freed with ddbg_free, or 0 where the bytes are no instruction.
// `thumb` is as for ddbg_decompile. Not safe to call from two threads at
// once, nor while another thread makes a copy of the process.
int ddbg_disassemble(const char *specdir, const char *slafile, int thumb, uint64_t addr,
                     const uint8_t *bytes, int len, char **out) {
  try {
    const Bytes given{bytes, len, addr};
    std::string text;
    const int size = disassemble(specdir, slafile, thumb, given, text);
    if (size <= 0 || size > len) return 0;
    *out = copy(text);
    return *out ? size : 0;
  } catch (...) {
    // A description half set up is not one to go on with.
    reader.reset();
    return 0;
  }
}

void ddbg_free(char *text) { free(text); }

}  // extern "C"
