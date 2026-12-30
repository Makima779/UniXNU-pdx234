// HID sensor page defaults: g and degrees/s. Round to 10^-4 g and
// 10^-3 deg/s. Both products are bounded by 2^31 * 57296.
static inline int32_t seeHidAxis(unsigned kind,int32_t micro) {
    const int64_t n=(int64_t)micro*(kind?57296:10000);
    const int64_t d=kind?1000000:9806650;
    return (int32_t)((n+(n<0?-d/2:d/2))/d);
}
