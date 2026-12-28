TARGET := iphone:clang:latest:14.0
ARCHS = arm64
DEBUG = 0
FINALPACKAGE = 1
FOR_RELEASE = 1

include $(THEOS)/makefiles/common.mk

TWEAK_NAME = NEXTASH

NEXTASH_FILES = Esp_Full.mm menu.mm AppLanguage.cpp AppLanguage.mm \
 load/load.mm load/imguiload.mm load/StreamerModeProtect.mm \
 RequireESP/AddressResolver.mm RequireESP/Runtime.mm RequireESP/SoftBypass.mm \
 PanelIdentity.cpp PanelChannel.mm \
 fishhook/fishhook.c \
 LIB/IMGUI/imgui.cpp LIB/IMGUI/imgui_draw.cpp LIB/IMGUI/imgui_tables.cpp \
 LIB/IMGUI/imgui_widgets.cpp LIB/IMGUI/imgui_impl_metal.mm

NEXTASH_FRAMEWORKS = UIKit Foundation QuartzCore CoreGraphics CoreText Metal MetalKit Security
NEXTASH_CCFLAGS = -std=c++17 -fno-rtti -fvisibility=hidden -fstack-protector-strong -DNDEBUG
NEXTASH_CFLAGS = -fobjc-arc -I. -Wno-deprecated-declarations -Wno-unused-variable -Wno-unused-value -Wno-unused-function
NEXTASH_LDFLAGS = -Wl,-dead_strip

include $(THEOS_MAKE_PATH)/tweak.mk
