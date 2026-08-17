#import <Foundation/Foundation.h>
#import <crt_externs.h>
#import <mach-o/loader.h>
#import <substrate.h>

#include <stdint.h>
#include <string.h>

namespace {

constexpr char kExpectedVersion[] = "__APP_VERSION__";
constexpr char kExpectedBuild[] = "__APP_BUILD__";

struct TargetIdentity {
    const char *bundleID;
    uint8_t uuid[16];
};

// Replace each zero UUID with the LC_UUID bytes from the analyzed executable.
constexpr TargetIdentity kTargets[] = {
__TARGET_ROWS__
};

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
            const auto *uuidCommand =
                reinterpret_cast<const struct uuid_command *>(command);
            memcpy(output, uuidCommand->uuid, 16);
            return true;
        }
        cursor += command->cmdsize;
    }
    return false;
}

bool IsConfiguredUUID(const uint8_t candidate[16]) {
    for (size_t index = 0; index < 16; ++index) {
        if (candidate[index] != 0) {
            return true;
        }
    }
    return false;
}

const TargetIdentity *FindTarget(NSString *bundleID) {
    for (const auto &target : kTargets) {
        NSString *expected = [NSString stringWithUTF8String:target.bundleID];
        if ([bundleID isEqualToString:expected]) {
            return &target;
        }
    }
    return nullptr;
}

bool HasExpectedIdentity(const struct mach_header_64 *header,
                         const uint8_t expected[16]) {
    uint8_t actual[16] = {};
    return IsConfiguredUUID(expected) && CopyImageUUID(header, actual) &&
           memcmp(actual, expected, sizeof(actual)) == 0;
}

void InstallTargetHooks(uintptr_t imageBase, NSString *bundleID) {
    (void)imageBase;
    (void)bundleID;

    // Add only signature-verified MSHookFunction calls here. Maintain a
    // separate offset table for each Bundle ID and executable UUID.
}

} // namespace

%ctor {
    @autoreleasepool {
        NSBundle *bundle = NSBundle.mainBundle;
        NSString *bundleID = bundle.bundleIdentifier;
        NSString *version = [bundle objectForInfoDictionaryKey:
            @"CFBundleShortVersionString"];
        NSString *build = [bundle objectForInfoDictionaryKey:@"CFBundleVersion"];

        NSString *expectedVersion =
            [NSString stringWithUTF8String:kExpectedVersion];
        NSString *expectedBuild = [NSString stringWithUTF8String:kExpectedBuild];
        if (![version isEqualToString:expectedVersion] ||
            ![build isEqualToString:expectedBuild]) {
            NSLog(@"[__TWEAK_NAME__] Unsupported version %@ (%@); skipped.",
                  version, build);
            return;
        }

        const TargetIdentity *target = FindTarget(bundleID);
        if (target == nullptr) {
            NSLog(@"[__TWEAK_NAME__] Unsupported Bundle ID %@; skipped.",
                  bundleID);
            return;
        }

        const auto *header = reinterpret_cast<const struct mach_header_64 *>(
            _NSGetMachExecuteHeader());
        if (!HasExpectedIdentity(header, target->uuid)) {
            NSLog(@"[__TWEAK_NAME__] Missing or mismatched executable UUID for %@; skipped.",
                  bundleID);
            return;
        }

        InstallTargetHooks(reinterpret_cast<uintptr_t>(header), bundleID);
        NSLog(@"[__TWEAK_NAME__] Hooks installed for %@.", bundleID);
    }
}
