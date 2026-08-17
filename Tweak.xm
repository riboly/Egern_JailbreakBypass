#import <Foundation/Foundation.h>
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
    uintptr_t denyAttach;
    uintptr_t debuggerCheck;
    uintptr_t injectionCheck;
    uintptr_t cryptidCheck;
    uintptr_t sideloadCheck;
    uintptr_t scInfoCheck;
};

constexpr FunctionOffsets kMainOffsets = {
    0x54E258,
    0x54E25C,
    0x54E28C,
    0x54F830,
    0x54F8C0,
    0x54FD04,
};

constexpr FunctionOffsets kPacketTunnelOffsets = {
    0x029D08,
    0x029D0C,
    0x029D3C,
    0x02B660,
    0x02B6F0,
    0x02BB34,
};

using CheckFunction = bool (*)(void);
using DenyAttachFunction = void (*)(void);

CheckFunction gOriginalDebuggerCheck = nullptr;
CheckFunction gOriginalInjectionCheck = nullptr;
CheckFunction gOriginalCryptidCheck = nullptr;
CheckFunction gOriginalSideloadCheck = nullptr;
CheckFunction gOriginalScInfoCheck = nullptr;
DenyAttachFunction gOriginalDenyAttach = nullptr;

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

void HookCheck(uintptr_t imageBase, uintptr_t offset, CheckFunction *original) {
    MSHookFunction(reinterpret_cast<void *>(imageBase + offset),
                   reinterpret_cast<void *>(&ReturnClean),
                   reinterpret_cast<void **>(original));
}

void InstallHooks(uintptr_t imageBase, const FunctionOffsets &offsets) {
    MSHookFunction(reinterpret_cast<void *>(imageBase + offsets.denyAttach),
                   reinterpret_cast<void *>(&IgnoreDenyAttach),
                   reinterpret_cast<void **>(&gOriginalDenyAttach));
    HookCheck(imageBase, offsets.debuggerCheck, &gOriginalDebuggerCheck);
    HookCheck(imageBase, offsets.injectionCheck, &gOriginalInjectionCheck);
    HookCheck(imageBase, offsets.cryptidCheck, &gOriginalCryptidCheck);
    HookCheck(imageBase, offsets.sideloadCheck, &gOriginalSideloadCheck);
    HookCheck(imageBase, offsets.scInfoCheck, &gOriginalScInfoCheck);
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
            _dyld_get_image_header(0));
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
