ARCHS = arm64 arm64e
TARGET = iphone:clang:latest:__MINIMUM_IOS__
THEOS_PACKAGE_SCHEME = rootless

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = __TWEAK_NAME__

__TWEAK_NAME___FILES = Tweak.xm
__TWEAK_NAME___CFLAGS = -fobjc-arc -Wall -Wextra -Werror
__TWEAK_NAME___FRAMEWORKS = Foundation
__TWEAK_NAME___LIBRARIES = substrate

include $(THEOS_MAKE_PATH)/tweak.mk
