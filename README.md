# sa-server-v2

A clean server for the revo client, built from the client's own packet definitions instead of the 2009 source headers.

**The rule:** nothing goes into this repository unless it is traced to the client binary, and every entry carries the address it came from. The client's packet table inside `CShell.dll` (`CNetwork::SetPacketValue`, one `mov dword [this+offset], (command << 16 | length)` per packet) is the definition of every outgoing packet: command number, byte length, member offset. Where the client is silent, the gap is written down as a gap; nothing is filled in from the 2009 source, and nothing is filled in from memory.

**القاعدة:** مفيش حاجة تدخل الريبو ده إلا وهي متتبعة للكلاينت نفسه، وكل سطر معاه العنوان اللي جه منه. جدول الرسائل اللي جوه `CShell.dll` (`CNetwork::SetPacketValue`) هو التعريف: رقم الرسالة، وحجمها بالبايت، ومكانها في الأوبجكت. وأي حاجة الكلاينت ساكت عنها تتكتب فراغ، مش تتظبط من سورس 2009 ولا من الذاكرة.

## Status

Only the packet table exists so far. No generated definitions, no handlers.

- `packets/client-packet-table.csv` - the client's outgoing packets: command, length, member offset, and the code address where it was recovered.
- `packets/README.md` - where each value came from, and what is still missing.

The old repository `daghta/sa-server-build` stays as it is, for reference. Nothing is copied from its packet headers.
