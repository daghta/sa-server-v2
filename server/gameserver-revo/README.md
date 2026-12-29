# The revo login on the game server

The login the deployed SAREVO client speaks (111 -> 112 nonce -> 113 opaque -> 101),
written against the full game-server tree and compiled there. This folder holds the files
exactly as they go into that tree, so the work survives even though this repository cannot
build the game server.

## Where each file goes

| here | in the server tree |
| --- | --- |
| `Share/Packet/LoginRevo.h` | `Share/Packet/LoginRevo.h`, next to `Login.h` |
| `GameServer/Player/State/Login/Revo.h` | same path |
| `GameServer/Player/State/Login/Revo.cpp` | same path, and add it to `GameServer.vcxproj` (`<ClCompile Include="Player\State\Login\Revo.cpp" />`) and to `GameServer.vcxproj.filters` |
| `GameServer/Player/State/Login/Init.cpp` | same path, replaces the existing file |
| `GameServer/Player/State/Login/Init.h` | same path, replaces the existing file |
| `GameServer/Query.h` | same path, adds `REQ_TICKET = 110` to `Query::Session::E_CODE` |

`db/004_ticket_consume_by_ip.sql` in this repository adds the procedure
`dbo.SA_ConsumeLaunchTicketByIp` and its index. It is a database change, not a source file.

## What was changed to make the files fit, and why

The files arrived written against a flat copy of the login folder. Three edits were needed
to place them in the real tree; nothing else in them was touched.

1. **The include path.** `Revo.cpp` and `Init.cpp` include `"./Share_Packet_Login_Revo.h"`,
   a name that exists nowhere in the tree. Both now include
   `"../../../../Share/Packet/LoginRevo.h"`, the same relative form those files already use
   for `Login.h`.
2. **The clan query lines.** The sent `Init.cpp` was based on the raw 2007 asset. The clan
   build had added two parameters to the login query in `onGamehiLogin`
   (`@o_user_type`, `@o_user_clan`); they are put back, in the same place, so the clan login
   query keeps its parameters.
3. **The project file.** `Revo.cpp` and `Revo.h` are added to `GameServer.vcxproj` and its
   filters. Without that MSBuild never compiles the new file.

## How identity is resolved

The client's 384 bytes at 113 are RSA-3072 ciphertext and the distribution holds no private
key (`flows/01-login.md`), so nothing decrypts them. Instead the launcher's launch ticket is
consumed by the address the launcher connected from, inside a 120-second window:
`REQ_TICKET` (110) calls `dbo.SA_ConsumeLaunchTicketByIp` with `@i_ip`,
`@i_window_seconds = 120`, and reads back `@o_rtn` and `@o_user_no` in `Revo::OnResponse`.

There is no registration of a query code against a procedure anywhere in the server: the
procedure name is set by the caller (`Builder::Build( pQuery, STRING( "..." ) )` writes
`CommandText`), and the code is only the label the response is routed by. So `REQ_TICKET`
needs the `Query.h` entry and nothing else.

## Build

Compiled in `daghta/sa-server-build`, branch `revo-login`, folder `revosrc/`: the assembled
clan-era tree (the `source-v1` `server-src.zip` plus the shop and clan files) with these
files applied. MSVC 19.44, x86 Release, `msbuild revosrc\Server.sln`. Result: builds, no
errors, and no warnings in any of the files in this folder. Nothing was run.
