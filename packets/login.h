// ===========================================================================
//  packets/login.h  -  the login flow, written from the client binary.
//
//  Read from SAREVO/CShell.dll, 4,669,440 bytes,
//  md5 4d06d83cb2f4939b7a9e690e5b2390e1, PE timestamp 2026-12-04 20:57:30,
//  image base 0x10000000. Every field carries the client address that writes
//  or reads it. See flows/01-login.md for the full account.
//
//  Not written from the 2009 source. Where the two disagree, this file wins.
// ===========================================================================
#pragma once

#pragma pack(push, 1)

// ---------------------------------------------------------------------------
//  CQ_Login - command 100, client -> server, the first packet on the wire.
//
//  Built at 0x10152e63..0x10152ed2 inside CNetwork::OnConnect (0x10152da0),
//  provider 0 (GameHI). Header default (636 / 100) written at 0x10162453.
// ---------------------------------------------------------------------------
struct CQ_Login
{
    enum { s_nCode = 100 };

    unsigned short  wLength;    // 0x000   2  0x10152ed2: 0x24 + strlen(szMemo), Memo capped at 601
    unsigned short  wCommand;   // 0x002   2  0x10162453: 100
    char            szIP[17];   // 0x004  17  0x10152e74..0x10152e85: the client's own local address
    char            szUserNo[13];//0x015  13  0x10152e90..0x10152ea5: this+0x1f94, from the UserNO
                                //          console variable, filled at 0x10110096 / 0x10110045
    char            szMemo[601];// 0x022 601  0x10152eb0..0x10152ecb: sprintf "hwid=%s|%s"
                                //          format string at 0x10309174

    // Field extents sum to 635. The client's own default length is 636 and its
    // computed length is 36 + strlen(szMemo). Read wLength; never assume 636,
    // and never assume szMemo is terminated inside the declared length.
};

// ---------------------------------------------------------------------------
//  SA_Login - command 101, server -> client. What the client expects back.
//
//  Parsed at 0x1015dc0f. Result byte read at 0x1015dc23, switch table at
//  0x1015de58 (13 entries, 0..12), index at 0x1015dc54, text at 0x1015dd5a.
// ---------------------------------------------------------------------------
struct SA_Login
{
    enum { s_nCode = 101 };

    struct E_RESULT { enum ENUM {
        SUCCESS                     = 0,    // sets the index, shows "Please wait." (0x10309820)
        FAIL_LOGINED                = 1,
        FAIL_LOGINED_DB             = 2,    // 1 and 2 share one handler
        FAIL_WRONG_ID               = 3,
        FAIL_DB                     = 4,
        FAIL_ADO                    = 5,
        FAIL_QUERY                  = 6,
        FAIL_DB_ERROR               = 7,
        FAIL_NETMARBLE_TIMEOUT      = 8,
        FAIL_NETMARBLE_DEC          = 9,
        FAIL_NETMARBLE_WRONG_IP     = 10,
        FAIL_BAD_PLAYER             = 11,
        FAIL_BANNED                 = 12,   // not in the 2009 enum; the client compares
                                            // the text with "banned" (0x10309830)
    }; };

    unsigned short  wLength;    // 0x000   2
    unsigned short  wCommand;   // 0x002   2  101
    unsigned char   byResult;   // 0x004   1  0x1015dc23
    unsigned char   byPad[3];   // 0x005   3
    int             nIndex;     // 0x008   4  0x1015dc54, logged as "My Unique Index: %d"
    char            szText[201];// 0x00c 201  0x1015dd5a
};

#pragma pack(pop)
