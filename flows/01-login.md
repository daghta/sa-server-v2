# Flow 01 - login

Every value below was read out of the client binary, not out of the 2009 source. Each row
carries the client address it came from. Where the client is silent, the gap is written as a
gap and the flow stops there.

## Which binary this was read from

| | |
| --- | --- |
| file | `SAREVO/CShell.dll` inside the archive `SAREVO-GameFull.rar` (Google Drive id `1Vz5n_XqBKwIQcLZRLc1r8xxpl_alSEG0`) |
| size | 4,669,440 bytes |
| md5 | `4d06d83cb2f4939b7a9e690e5b2390e1` |
| crc32 | `f99cf7ce` (equals the CRC32 stored in the archive header, so the extraction is intact) |
| PE timestamp | 2026-12-04 20:57:30 |
| image base | `0x10000000` |
| section map used for every address below | `.text` VMA `0x10001000` at file offset `0x400`; `.rdata` VMA `0x102e8000` at file offset `0x2e7400` |

The archive carries a second copy at `SAREVO/game/CShell.dll` (3,973,120 bytes, 2026-12-17).
That is a **different build**: its packet table has different member offsets and does not
contain command 100 at all (see `packets/client-packet-table.csv`, which was read from it).
Which of the two the launcher actually loads is **not settled** and is recorded at the bottom
of this file as an open gap. Everything below is the root copy.

## What the client sends, and when

`CNetwork::OnConnect` is at `0x10152da0`. It sets `m_bConnected = TRUE` (`0x10152dc3`), reads
the provider id from `this+0x1f90` (`0x10152dbd`) and dispatches through the jump table at
`0x10152fec`:

| provider | target | what it sends |
| --- | --- | --- |
| 0 | `0x10152dde` | command 100, `CQ_Login` - the GameHI path |
| 1 | `0x10152eff` | command 108, `CQ_LoginNetmarble` (certificate path) |
| 2 | `0x10152fd1` | a 128-byte packet at `this+0x14da`, header length `0x80`, command word `0x458a` |
| 3 | `0x10152fd6` | nothing |
| 4 | `0x10152fd1` | same 128-byte packet as provider 2 |

Provider 0 is the one that matters here: it is what the client picks when the `Service`
console variable is absent. The client reads `Service` at `0x1010ff53` and compares it with
`cj_internet` (`0x10302590`); when the variable is missing or not `cj_internet` the provider
stays 0. This is the same rule the 2009 source has, and the binary keeps it.

**So the first packet on the wire is command 100, and there is no handshake before it.**

### CQ_Login - command 100, sent client -> server

Built at `0x10152e63`-`0x10152ed2`. Header default written once by the constructor at
`0x10162453` (`movl $0x64027c,0x788(%ecx)` = length 636, command 100).

| offset | size | field | written at | notes |
| --- | --- | --- | --- | --- |
| 0x000 | 2 | length, little-endian WORD | `0x10152ed2` (`mov %cx,(%esi)`) | `0x24 + strlen(Memo)`, Memo capped at 601 chars; constructor default 636 |
| 0x002 | 2 | command = 100 | `0x10162453` | |
| 0x004 | 17 | `szIP`, ASCII, NUL padded | `0x10152e74`-`0x10152e85` | source: virtual call `*0x74(%eax)` on the object at `this+0x580` with `this+0x754`, the client's own local address |
| 0x015 | 13 | `szUserNo`, ASCII, NUL padded | `0x10152e90`-`0x10152ea5` | source: `this+0x1f94`, 13 bytes, part of `m_LocalInfo` |
| 0x022 | 601 | `szMemo`, ASCII, NUL padded | `0x10152eb0`-`0x10152ecb` | `sprintf(buf, 600, "hwid=%s|%s", ...)` at `0x10152e3e`, format string at `0x10309174` |

Field extents sum to 635 bytes (2+2+17+13+601), while the client's own default length is 636
and its computed length is `0x24 + strlen(Memo)` = 36 + Memo. So the client's length is two
bytes more than the fixed prefix plus the Memo text. **A server must read the length from the
header and not assume 636**, and must not assume the Memo is NUL-terminated inside the
declared length.

Where `szUserNo` comes from: `m_LocalInfo` is filled at `0x10110096` (`call 0x10162400`,
which copies 0x50 bytes to `this+0x1f90`). The string it copies is the `UserNO` console
variable, read at `0x10110045` from the literal at `0x10303c08`. The launcher supplies it on
the command line as `+UserNO <id>`. There is no password anywhere in this packet.

### SA_Login - command 101, expected server -> client

The client parses it at `0x1015dc0f`: `movzbl 0x4(%edi),%eax` (`0x1015dc23`) is the result,
the switch table is at `0x1015de58` (13 entries, 0..12), `0x8(%edi)` is the index
(`0x1015dc54`), `0xc(%edi)` is the text (`0x1015dd5a`).

| offset | size | field | read at |
| --- | --- | --- | --- |
| 0x000 | 2 | length WORD | frame parser |
| 0x002 | 2 | command = 101 | frame parser |
| 0x004 | 1 | result code | `0x1015dc23` |
| 0x005 | 3 | padding | - |
| 0x008 | 4 | index / user index | `0x1015dc54`, logged as `[NETWORK] My Unique Index: %d` |
| 0x00c | 201 | text, NUL padded | `0x1015dd5a`, compared with `banned` |

Result codes the client acts on: 0 success (sets the index, shows `Please wait.` at
`0x10309820`); 1 and 2 share one handler; 3, 4, 9, 10 have their own; 5-8 and 11 fall into a
generic error path; **12 is the banned path** (`0x1015dd5a`, text compared with `banned` at
`0x10309830`, then `0x10152400`). 12 is above the 2009 enum, which stops at 11
(`FAIL_BAD_PLAYER`), so the revo client added a result code the 2009 source does not know.

## The server definition written from this

`packets/login.h` in this repository carries the two structs with the same offsets, sizes and
the client address for every field. It is the definition; this section is only the reasoning.

What the server has to do for this flow:

1. On accept, the first packet must be command 100. Anything else closes the session (the
   2009 `Init::OnPacket` already does this through its `default:` branch).
2. Read `szUserNo` from offset 0x015, at most 13 bytes, treat it as at most 12 characters.
3. Read `szIP` from 0x004 for the client address, and `szMemo` from 0x022 as the HWID string;
   pass it to the database as the comment field, truncated to 600.
4. Reply with command 101: result byte at 0x004, index at 0x008, text at 0x00c. Length 4 + 1
   + 3 + 4 + 201 = 213 bytes, or shorter if the text is cut.

## Database

The flow needs exactly these columns and this procedure, all of which the 2009 schema already
has (`schema.sql`, release `db-schema`):

* `mb_usr` - `user_no`, `login_flag`, `user_nick`, `user_type`, `login_time`, `ServerID`,
  `ipt_ip_addr`.
* `GM_CHARACTER` - `user_no`, `a_model_id`, `a_headskin_id`, `a_bodyskin_id`, `b_model_id`,
  `b_headskin_id`, `b_bodyskin_id`.
* `SP_GS_MB_LOGIN` - `@i_user_no varchar(20)`, `@i_login_flag int`, `@i_ipt_ip_addr
  varchar(15)`, `@i_ServerID char(4)`, `@i_comm varchar(600)`, plus the `@o_*` outputs.
* `SP_GS_MB_LOGOUT` - same key fields, `@i_login_flag = 0`.

Result codes out of `SP_GS_MB_LOGIN`: 0 success, -1 empty user_no, -2 user not found,
1 `login_flag <> 0` (already logged in), 2 no nickname or no character row, -12 no character.

There is **no** `SA_USERS` table and no PREAUTH column anywhere in the schema. The previous
login implementation looked the user up in `SA_USERS`; that table does not exist.

## What of the old server survives, what is rewritten, what is dropped

| piece | decision | reason |
| --- | --- | --- |
| `Init::OnPacket` case 100 -> `onGamehiLogin` (`GameServer/Player/State/Login/Init.cpp:39-52,163-247`) | **survives unchanged** | it already reads `GetUserNo()`, `GetIP()`, `GetMemo()` from exactly the struct the client sends, and builds `SP_GS_MB_LOGIN` with `@i_login_flag = 1` |
| `Logining::OnResponse` result switch (`Logining.cpp:75-190`) | **survives**, one addition | it maps every code the client knows except 12; add 12 -> banned, since the revo client has that case and the 2009 enum does not |
| `CQ_LoginEx`, command 110 (`srv-add/LoginEx.h`, `db/002_login_ex.sql`) | **dropped** | the client has no such packet: no table entry, no handler, no string. Nothing can ever send it |
| the 111/112/113 handshake and the PREAUTH listener on port+2 (`revo/revo-login.patch`) | **dropped** | in this build the client's first packet is 100, sent straight from `OnConnect`; the client never opens a second connection, and its `UserNO` comes from the launcher's command line, not from a PREAUTH line |
| `Logining::OnClose` (`Logining.cpp:41`) | **rewritten** | `LogoutProcess()` is commented out there, so a client that dies between sending 100 and the DB reply leaves `login_flag = 1` and the account cannot log in again. Clear the flag on close in this state too |
| packet length handling | **rewritten** | the client sends `0x24 + strlen(Memo)`, not 636; the server must take the length from the header and clamp the Memo to 600 |

## Open gaps

1. **Which build runs.** The addresses above are the root `SAREVO/CShell.dll`. The project's
   own client tree is `client\Game\CShell.dll` (`build-v28.ps1:996`, `build-v40.ps1:1036`),
   which in the archive is the 3,973,120-byte 2026-12-17 build - a different revision whose
   packet table has no command 100 in it. Its login was not read. Until that file is in hand
   the flow is defined for one build and unverified for the other.
2. **The 128-byte packet at `this+0x14da`** (providers 2 and 4, header length 0x80, command
   word 0x458a, four strings at 0x004/0x015/0x02b/0x040). It is built at `0x1014f460` and
   never sent by this build; what it is for is not established.
3. **The md5 of the game copy** is recorded twice in this project and the two records differ:
   `packets/README.md` says `5467cece716992ec2b609c45b88ea035`, the earlier audit report says
   `5467eece716992ec2b609c45b88ea035`. The file is not in hand, so neither is confirmed.
