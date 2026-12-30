#pragma once
#ifndef PDX_BT_DEBUG_POWER
#define PDX_BT_DEBUG_POWER 0
#endif
static inline int pdxAllowPower(int platform,const char *identity){
    return PDX_BT_DEBUG_POWER || (platform && identity &&
        (!strcmp(identity,"com.apple.BlueTool") || !strcmp(identity,"com.apple.bluetoothd")));
}
