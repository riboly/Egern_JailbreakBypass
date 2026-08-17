#import <Foundation/Foundation.h>
#import <crt_externs.h>
#import <mach-o/dyld.h>
#import <mach-o/loader.h>
#import <substrate.h>

#include <stdint.h>
#include <string.h>

namespace {

constexpr char kExpectedVersion[] = "2.20.0";
constexpr char kExpectedBuild[] = "783";

constexpr char kMainBundleID[] = "com.bytecrossing.Egern";
constexpr uint8_t kMainUUID[16] = {
    0x4A, 0xC3, 0x8D, 0x30, 0xB3, 0xC3, 0x30, 0xE4,
    0x87, 0xF1, 0x1B, 0xB1, 0x12, 0xBD, 0xA1, 0x6A,
};

constexpr char kPacketTunnelBundleID[] =
    "com.bytecrossing.Egern.EgernPacketTunnel";
constexpr uint8_t kPacketTunnelUUID[16] = {
    0x83, 0x45, 0xEA, 0xE8, 0xAD, 0xFB, 0x31, 0x06,
    0xA2, 0x24, 0xCF, 0x90, 0x26, 0x23, 0xBB, 0xCB,
};

struct FunctionOffsets {
    uintptr_t debuggerCheck;
    uintptr_t injectionCheck;
    uintptr_t cryptidCheck;
    uintptr_t sideloadCheck;
    uintptr_t scInfoCheck;
};

struct ImageOffsets {
    FunctionOffsets exportedChecks;
    uintptr_t denyAttachImpl;
    uintptr_t debuggerCheckImpl1;
    uintptr_t debuggerCheckImpl2;
    uintptr_t injectionCheckImpl;
    const uintptr_t *protectionCallbacks;
    size_t protectionCallbackCount;
    const uintptr_t *terminationHandlers;
    size_t terminationHandlerCount;
};

constexpr uintptr_t kMainProtectionCallbacks[] = {
    0x3E4F70,
    0x3E5888,
    0x3E61A0,
    0x3E6E78,
    0x3E7B50,
    0x3E8BE4,
    0x3E9C78,
    0x3EA51C,
    0x3EADC0,
    0x3EB61C,
    0x3EBE78,
};

constexpr uintptr_t kMainTerminationHandlers[] = {
    0x3EC7E0,
    0x3EC948,
    0x3EC990,
    0x3ECAB0,
    0x3ECAC0,
};

constexpr ImageOffsets kMainOffsets = {
    {
    0x54E25C,
    0x54E28C,
    0x54F830,
    0x54F8C0,
    0x54FD04,
    },
    0x5605D0,
    0x5605F4,
    0x5606A0,
    0x5606F0,
    kMainProtectionCallbacks,
    sizeof(kMainProtectionCallbacks) / sizeof(kMainProtectionCallbacks[0]),
    kMainTerminationHandlers,
    sizeof(kMainTerminationHandlers) / sizeof(kMainTerminationHandlers[0]),
};

constexpr uintptr_t kPacketTunnelProtectionCallbacks[] = {
    0x02085C,
    0x021000,
    0x0217A4,
    0x02233C,
    0x022ED4,
    0x023620,
    0x023D6C,
    0x02448C,
};

constexpr uintptr_t kPacketTunnelTerminationHandlers[] = {
    0x029890,
    0x0298D8,
    0x029A08,
    0x029A18,
};

constexpr ImageOffsets kPacketTunnelOffsets = {
    {
    0x029D0C,
    0x029D3C,
    0x02B660,
    0x02B6F0,
    0x02BB34,
    },
    0x03CC94,
    0x03CCB8,
    0x03CD64,
    0x03CDB4,
    kPacketTunnelProtectionCallbacks,
    sizeof(kPacketTunnelProtectionCallbacks) /
        sizeof(kPacketTunnelProtectionCallbacks[0]),
    kPacketTunnelTerminationHandlers,
    sizeof(kPacketTunnelTerminationHandlers) /
        sizeof(kPacketTunnelTerminationHandlers[0]),
};

bool ReturnClean(void) {
    return false;
}

void IgnoreDenyAttach(void) {
}

bool CopyImageUUID(const struct mach_header_64 *header, uint8_t output[16]) {
    if (header == nullptr || header->magic != MH_MAGIC_64 ||
        header->cputype != CPU_TYPE_ARM64) {
        return false;
    }

    const auto *cursor = reinterpret_cast<const uint8_t *>(header + 1);
    const auto *commandsEnd = cursor + header->sizeofcmds;
    for (uint32_t index = 0; index < header->ncmds; ++index) {
        if (cursor + sizeof(struct load_command) > commandsEnd) {
            return false;
        }

        const auto *command =
            reinterpret_cast<const struct load_command *>(cursor);
        if (command->cmdsize < sizeof(struct load_command) ||
            cursor + command->cmdsize > commandsEnd) {
            return false;
        }

        if (command->cmd == LC_UUID &&
            command->cmdsize >= sizeof(struct uuid_command)) {
            const auto *uuid =
                reinterpret_cast<const struct uuid_command *>(command);
            memcpy(output, uuid->uuid, 16);
            return true;
        }
        cursor += command->cmdsize;
    }
    return false;
}

bool HasExpectedIdentity(const struct mach_header_64 *header,
                         const uint8_t expectedUUID[16]) {
    uint8_t actualUUID[16] = {};
    return CopyImageUUID(header, actualUUID) &&
           memcmp(actualUUID, expectedUUID, sizeof(actualUUID)) == 0;
}

void HookCheck(uintptr_t imageBase, uintptr_t offset) {
    MSHookFunction(reinterpret_cast<void *>(imageBase + offset),
                   reinterpret_cast<void *>(&ReturnClean),
                   nullptr);
}

void HookVoid(uintptr_t imageBase, uintptr_t offset) {
    MSHookFunction(reinterpret_cast<void *>(imageBase + offset),
                   reinterpret_cast<void *>(&IgnoreDenyAttach),
                   nullptr);
}

void InstallHooks(uintptr_t imageBase, const ImageOffsets &offsets) {
    HookCheck(imageBase, offsets.exportedChecks.debuggerCheck);
    HookCheck(imageBase, offsets.exportedChecks.injectionCheck);
    HookCheck(imageBase, offsets.exportedChecks.cryptidCheck);
    HookCheck(imageBase, offsets.exportedChecks.sideloadCheck);
    HookCheck(imageBase, offsets.exportedChecks.scInfoCheck);

    HookVoid(imageBase, offsets.denyAttachImpl);
    HookCheck(imageBase, offsets.debuggerCheckImpl1);
    HookCheck(imageBase, offsets.debuggerCheckImpl2);
    HookCheck(imageBase, offsets.injectionCheckImpl);

    for (size_t index = 0; index < offsets.protectionCallbackCount; ++index) {
        HookVoid(imageBase, offsets.protectionCallbacks[index]);
    }
    for (size_t index = 0; index < offsets.terminationHandlerCount; ++index) {
        HookVoid(imageBase, offsets.terminationHandlers[index]);
    }
}

} // namespace

%ctor {
    @autoreleasepool {
        NSBundle *bundle = NSBundle.mainBundle;
        NSString *bundleID = bundle.bundleIdentifier;
        NSString *version = [bundle objectForInfoDictionaryKey:
            @"CFBundleShortVersionString"];
        NSString *build = [bundle objectForInfoDictionaryKey:@"CFBundleVersion"];

        NSString *expectedVersion = [NSString stringWithUTF8String:kExpectedVersion];
        NSString *expectedBuild = [NSString stringWithUTF8String:kExpectedBuild];
        if (![version isEqualToString:expectedVersion] ||
            ![build isEqualToString:expectedBuild]) {
            NSLog(@"[EgernJailbreakBypass] Unsupported Egern version %@ (%@); "
                   "hooks were not installed.", version, build);
            return;
        }

        const auto *header = reinterpret_cast<const struct mach_header_64 *>(
            _NSGetMachExecuteHeader());
        const uintptr_t imageBase = reinterpret_cast<uintptr_t>(header);

        NSString *mainBundleID = [NSString stringWithUTF8String:kMainBundleID];
        NSString *packetTunnelBundleID =
            [NSString stringWithUTF8String:kPacketTunnelBundleID];
        if ([bundleID isEqualToString:mainBundleID] &&
            HasExpectedIdentity(header, kMainUUID)) {
            InstallHooks(imageBase, kMainOffsets);
            NSLog(@"[EgernJailbreakBypass] Main application hooks installed.");
            return;
        }

        if ([bundleID isEqualToString:packetTunnelBundleID] &&
            HasExpectedIdentity(header, kPacketTunnelUUID)) {
            InstallHooks(imageBase, kPacketTunnelOffsets);
            NSLog(@"[EgernJailbreakBypass] Packet Tunnel hooks installed.");
            return;
        }

        NSLog(@"[EgernJailbreakBypass] Bundle or Mach-O UUID mismatch for %@; "
               "hooks were not installed.", bundleID);
    }
}
