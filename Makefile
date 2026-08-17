ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:16.0
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = EgernJailbreakBypass

EgernJailbreakBypass_FILES = Tweak.xm
EgernJailbreakBypass_CFLAGS = -fobjc-arc -Wall -Wextra -Werror
EgernJailbreakBypass_FRAMEWORKS = Foundation
EgernJailbreakBypass_LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk

