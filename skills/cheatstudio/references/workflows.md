# cheatstudio workflows — worked call chains

Concrete tool-call sequences for the common jobs. `→` means "then"; user
turns are in *italics*. All failures below are abbreviated to the
interesting fields; real responses carry full `corrective_action` strings.

## W1 — Find the gold counter (exact value known)

*User: "The gold shows 1250. Find it — it's a 4-byte int, then freeze it at
999999."*

```
get_server_state()
  → {state: "no_target"}                      # nothing attached yet
list_processes(filter="game")
  → [{pid: 4242, name: "game.bin"}, ...]
attach(4242)
  → {success: true}
scan_new(type="int32", scan_type="exact", value=1250)
  → {status: "completed", match_count: 37}
*User: spends 300 gold → display shows 950*
scan_next(scan_type="exact", value=950)
  → {match_count: 2}
*User: buys something else → 800*
scan_next(scan_type="exact", value=800)
  → {match_count: 1}
get_scan_results()
  → {results: [{address: "0x7f2a1c0e4d30", value: 800}]}
list_modules()
  → ... binary base 0x7f2a1c060000 → expr "game.bin+0x84d30"
write_memory("game.bin+0x84d30", "int32", 999999)
  → {success: true, bytes_written: 4}         # read-back verified
*User: "the display shows 999999!"*
freeze_add("game.bin+0x84d30", "int32", 999999, description="Gold")
  → {id: "rec_1", freeze_type: "default"}
table_save("/home/me/gold.ct")
  → {format: "ce", count: 1}
```

Notes: every narrowing step waits for a real in-game change; the final
address is stored as module+offset, not raw; the freeze is added only after
the write visibly worked.

## W2 — Unknown-value scan (health bar, no number shown)

```
scan_new(type="float", scan_type="unknown")
  → {status: "scanning"}                       # big address space
get_scan_progress()
  → {status: "scanning", progress: 0.42}
get_scan_progress()
  → {status: "completed", match_count: 412503}
*User: takes damage → health went DOWN*
scan_next(scan_type="decreased")
  → {match_count: 19711}
*User: heals → UP, but not to full*
scan_next(scan_type="increased")
  → {match_count: 903}
*User: repeats damage/heal twice more*
scan_next("decreased") → 41   scan_next("increased") → 3
scan_next("unchanged")        # user changed nothing this round
  → {match_count: 1}                          # only the real health sat still
```

`increased/decreased` rounds converge fast on float bars. If two candidates
survive, one is usually the display mirror — a test write tells them apart
(the game ignores the mirror).

## W3 — Import a Cheat Engine table and adopt live values

*User: "I have gold.ct from CE — load it and freeze what you can."*

```
table_load("/home/me/gold.ct")
  → {format: "ce", imported: 5, enabled: 3, disabled: 2,
     warnings: ["entry 'Player POS': address 'game.exe+BASE+1A2B3' did not
                 resolve now (...); using the stored one", ...]}
freeze_list()
  → entries with ids rec_1..rec_5
```

Disabled entries had no value in the CE table and no readable memory at
import time. Two options: attach/verify the address then
`freeze_set_value(id, v)` + `freeze_toggle(id, True)`; or fix the table and
re-import. `table_save("gold.json")` afterwards converts the whole thing to
the lossless native format.

## W4 — Freeze semantics in one breath

```
freeze_add(addr, "int32", 100, "HP floor", freeze_type="allow_increase")
# game damages HP 40 → worker restores 100 within 100 ms
# game buffs  HP 130 → stays 130 (growth allowed)

freeze_add(addr, "float", 99.9, "Heat cap", freeze_type="allow_decrease")
# game overheats to 120 → pulled back to 99.9
# game cools to 12      → stays 12

freeze_toggle("rec_2")        # → {enabled: false}   worker skips it
freeze_set_value("rec_2", 50) # new target, applied next tick
```

Hard `default` freezes fight the game every tick — if that crashes the
game, switch the mode instead of removing the cheat.

## W5 — Bake a standalone trainer

```
# table already holds: Gold (int32, default 999999), HP floor (allow_increase)
bake_trainer("/home/me/game_trainer", process_name="game.bin")
  → {success: true, entries_baked: 2, size_bytes: 19416,
     warnings: ["'Camera XYZ': address 0x7ffc... is not in any module
                 (heap/stack) — baked as an absolute address, ASLR will
                 break it across runs"]}
```

*User runs on a fresh game launch:*

```
./game_trainer            # TUI: 1..9 toggle, q quit
./game_trainer --check    # apply enabled entries once, print a report, exit 0
./game_trainer --hold 10  # freeze for 10 seconds, then exit
```

Warnings matter: the heap entry works only while that launch's addresses
hold. Rebake after re-finding it (or keep it out of the trainer).

## W6 — Offline table prep (no target at all)

```
table_load("/home/me/known-offsets.json")
  → {imported: 4, enabled: 4}      # stored values + stored addresses
get_server_state()
  → {state: "no_target", freeze: {total: 4, enabled: 4, running: false}}
list_processes(filter="game") → attach(4242)
  # attach fires the process-change reset: the registry is now EMPTY
table_load("/home/me/known-offsets.json")
  → {imported: 4, enabled: 4}      # addresses re-resolved against the LIVE map now
```

Loading BEFORE attaching works for editing/sharing (the file is the source
of truth), but every successful attach — including the first — fires the
process-change reset and clears the registry. The canonical flow is:
attach first, then `table_load` so addresses resolve against the live map
in one step.

Loading BEFORE attaching keeps stored addresses; loading AFTER attaching
re-resolves every `module+offset`/expression against the live map — the
latter is what you want on a fresh run.

## W7 — Entity & Structure Discovery (Characters, Squads, Inventories)

*User: "Find my character 'Hero' in squad 'Squad_1', and map all their stats (Strength, Agility, Athletics...)."*

### Path A: From a known field (Fastest & most reliable)
Suppose you already found Currency/Gold (`0x219d94e8`) or a single stat:

```
# 1. Place a watchpoint on the known address to capture accessing instructions
find_what_accesses(addr="0x219d94e8", duration=2.0)
  → hits: [{pc: "0x140223a10", disasm: "mov eax, [rbx + 0x48]",
            registers: {rbx: "0x219d94a0", ...}}]
# 2. Extract base pointer and offset:
#    Offset of currency is 0x48; RBX = 0x219d94a0 is the Squad/Faction struct base!
# 3. Disassemble surrounding code to see other fields or unit list:
disassemble(addr_or_expr="0x140223a00", count=16)
  → instructions accessing [rbx + 0x50] (unit count), [rbx + 0x58] (pointer to units array)
# 4. Traverse units array to reach character structs:
read_pointer_chain(base="0x219d94a0", offsets=[0x58, 0x00]) # first member
```

### Path B: Dynamic float stat narrowing
When no other anchor exists:

```
# 1. Start a fresh float scan for current stat (e.g. Athletics = 3)
scan_new(type="float", scan_type="exact", value=3.0)
  → {match_count: 85200}
*User: performs action → Athletics grows to 4*
# 2. Narrow without starting a new scan!
scan_next(scan_type="exact", value=4.0)
  → {match_count: 2}
get_scan_results()
  → [{address: "0x4a609e7c", value: 4.0}, {address: "0x4a609e84", value: 4.0}]
# 3. DO NOT guess neighbor fields in hex dumps! Trap the base pointer immediately:
find_what_accesses(addr="0x4a609e7c", duration=2.0)
  → hit: "fadd dword ptr [rcx + 0x64]", registers: {rcx: "0x4a609e18"}
# 4. RCX is the Character struct base; 0x64 is the Athletics offset!
```

### Path C: Pointer search from name string

```
# 1. Scan for the name string
scan_new(type="string", value="Hero")
  → {results: [{address: "0x1a3fed08"}]}
# 2. In C++, std::string buffers do NOT embed the character struct after them.
#    Search for POINTERS TO the string buffer:
scan_new(type="int64", scan_type="exact", value=0x1a3fed08)
  → {results: [{address: "0x4a609e20"}]}
# 3. 0x4a609e20 is the 'name' pointer inside the Character struct!
```

## W8 — Anti-pattern epilogue (what NOT to retry)

```
attach("4242")                # digit = PID needle; fine
attach(4242)                  # already attached → ALREADY_DEBUGGING
                              # → error suggests detach or force=True
scan_next("exact", value=900) # with no session
  → {success: false, corrective_action: "call scan_new first ..."}
freeze_add("libc.so.6+0x0", "string", "x", freeze_type="allow_increase")
  → {success: false, error: "...needs a numeric type..."}
```

Read `corrective_action`, fix the cause, move on — never loop-retry.
