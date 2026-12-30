// SPDX-License-Identifier: BSD-2-Clause-Patent
// Jump thunks into stock prelinked com.apple.iokit.IOAudio2Family (iOS 27.0.1 24A446).
// Each target is vm_kernel_slide + unslid kernelcache VM address.
.macro IOA2_THUNK name, lo0, lo16, lo32, lo48
.p2align 2
.globl \name
\name:
    bti c
    adrp x16, _vm_kernel_slide@PAGE
    ldr x16, [x16, _vm_kernel_slide@PAGEOFF]
    movz x17, #\lo0
    movk x17, #\lo16, lsl #16
    movk x17, #\lo32, lsl #32
    movk x17, #\lo48, lsl #48
    add x16, x16, x17
    br x16
.endm

.text
// Constructor / Destructor
// IOAudio2Device::IOAudio2Device(const OSMetaClass *) @ 0xfffffff00986bd90
IOA2_THUNK __ZN14IOAudio2DeviceC2EPK11OSMetaClass, 0xbd90, 0x0986, 0xfff0, 0xffff
// IOAudio2Device::~IOAudio2Device() (D2) @ 0xfffffff00986be00
IOA2_THUNK __ZN14IOAudio2DeviceD2Ev, 0xbe00, 0x0986, 0xfff0, 0xffff

// IOService overrides implemented by IOAudio2Device
// free() @ 0xfffffff00986c054
IOA2_THUNK __ZN14IOAudio2Device4freeEv, 0xc054, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_free, 0xc054, 0x0986, 0xfff0, 0xffff
// init(OSDictionary *) @ 0xfffffff00986c004
IOA2_THUNK __ZN14IOAudio2Device4initEP12OSDictionary, 0xc004, 0x0986, 0xfff0, 0xffff
// setProperties(OSObject *) @ 0xfffffff00986c470
IOA2_THUNK __ZN14IOAudio2Device13setPropertiesEP8OSObject, 0xc470, 0x0986, 0xfff0, 0xffff
// configureReport @ 0xfffffff00986d3a4
IOA2_THUNK __ZN14IOAudio2Device15configureReportEP19IOReportChannelListjPvS2_, 0xd3a4, 0x0986, 0xfff0, 0xffff
// updateReport @ 0xfffffff00986d25c
IOA2_THUNK __ZN14IOAudio2Device12updateReportEP19IOReportChannelListjPvS2_, 0xd25c, 0x0986, 0xfff0, 0xffff
// start(IOService *) @ 0xfffffff00986c13c
IOA2_THUNK __ZN14IOAudio2Device5startEP9IOService, 0xc13c, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_start, 0xc13c, 0x0986, 0xfff0, 0xffff
// stop(IOService *) @ 0xfffffff00986c3f4
IOA2_THUNK __ZN14IOAudio2Device4stopEP9IOService, 0xc3f4, 0x0986, 0xfff0, 0xffff
// newUserClient @ 0xfffffff00986c90c
IOA2_THUNK __ZN14IOAudio2Device13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient, 0xc90c, 0x0986, 0xfff0, 0xffff

// IOAudio2Device virtual methods (vt+0x540 .. vt+0x620)
// 0x540 isIOEngineRunning() const @ 0xfffffff00986c55c
IOA2_THUNK __ZNK14IOAudio2Device17isIOEngineRunningEv, 0xc55c, 0x0986, 0xfff0, 0xffff
// 0x548 startIOEngine() @ 0xfffffff00986c56c
IOA2_THUNK __ZN14IOAudio2Device13startIOEngineEv, 0xc56c, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_startIOEngine, 0xc56c, 0x0986, 0xfff0, 0xffff
// 0x550 stopIOEngine() @ 0xfffffff00986c69c
IOA2_THUNK __ZN14IOAudio2Device12stopIOEngineEv, 0xc69c, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_stopIOEngine, 0xc69c, 0x0986, 0xfff0, 0xffff
// 0x558 startIOEngineWithFlags(uint32_t, uint64_t *) @ 0xfffffff00986c7c8
IOA2_THUNK __ZN14IOAudio2Device22startIOEngineWithFlagsEjPy, 0xc7c8, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_startIOEngineWithFlags, 0xc7c8, 0x0986, 0xfff0, 0xffff
// 0x560 stopIOEngineWithFlags(uint32_t, uint64_t *) @ 0xfffffff00986c82c
IOA2_THUNK __ZN14IOAudio2Device21stopIOEngineWithFlagsEjPy, 0xc82c, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_stopIOEngineWithFlags, 0xc82c, 0x0986, 0xfff0, 0xffff
// 0x568 @ 0xfffffff00986c890
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot568Eyyyyyy, 0xc890, 0x0986, 0xfff0, 0xffff
// 0x570 getIOEngineStatus() const @ 0xfffffff00986c8cc
IOA2_THUNK __ZNK14IOAudio2Device17getIOEngineStatusEv, 0xc8cc, 0x0986, 0xfff0, 0xffff
IOA2_THUNK _native_ioa2_super_getIOEngineStatus, 0xc8cc, 0x0986, 0xfff0, 0xffff
// 0x578 @ 0xfffffff00986c89c
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot578Ejjj, 0xc89c, 0x0986, 0xfff0, 0xffff
// 0x580 @ 0xfffffff00986c8ac
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot580Ejj, 0xc8ac, 0x0986, 0xfff0, 0xffff
// 0x588 @ 0xfffffff00986c8bc
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot588Eyyyyyy, 0xc8bc, 0x0986, 0xfff0, 0xffff
// 0x590 @ 0xfffffff00986cbc0
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot590EP24IOAudio2DeviceUserClient, 0xcbc0, 0x0986, 0xfff0, 0xffff
// 0x598 registerNotificationPort(ipc_port *, uint32_t, uint32_t) @ 0xfffffff00986cc78
IOA2_THUNK __ZN14IOAudio2Device24registerNotificationPortEP8ipc_portjj, 0xcc78, 0x0986, 0xfff0, 0xffff
// 0x5a0 sendSingleNotification @ 0xfffffff00986cca8
IOA2_THUNK __ZN14IOAudio2Device22sendSingleNotificationEjjjjyy, 0xcca8, 0x0986, 0xfff0, 0xffff
// 0x5a8 sendMultiNotification @ 0xfffffff00986cd14
IOA2_THUNK __ZN14IOAudio2Device21sendMultiNotificationEjPK20IOAudio2Notification, 0xcd14, 0x0986, 0xfff0, 0xffff
// 0x5b0 clientMemoryForType @ 0xfffffff00986ce0c
IOA2_THUNK __ZN14IOAudio2Device19clientMemoryForTypeEjPjPP18IOMemoryDescriptor, 0xce0c, 0x0986, 0xfff0, 0xffff
// 0x5b8 setControlValue @ 0xfffffff00986cf90
IOA2_THUNK __ZN14IOAudio2Device15setControlValueEjjPj, 0xcf90, 0x0986, 0xfff0, 0xffff
// 0x5c0 setMultiControlValue @ 0xfffffff00986cfa8
IOA2_THUNK __ZN14IOAudio2Device20setMultiControlValueEPjS0_yPy, 0xcfa8, 0x0986, 0xfff0, 0xffff
// 0x5c8 moveBlockControlData @ 0xfffffff00986cfb8
IOA2_THUNK __ZN14IOAudio2Device20moveBlockControlDataEjjj, 0xcfb8, 0x0986, 0xfff0, 0xffff
// 0x5d0 requestConfigChange @ 0xfffffff00986cfc8
IOA2_THUNK __ZN14IOAudio2Device19requestConfigChangeEjjyy, 0xcfc8, 0x0986, 0xfff0, 0xffff
// 0x5d8 handleConfigChange @ 0xfffffff00986d0ec
IOA2_THUNK __ZN14IOAudio2Device18handleConfigChangeEP20IOAudio2Notificationy, 0xd0ec, 0x0986, 0xfff0, 0xffff
// 0x5e0 @ 0xfffffff00986d1d8
IOA2_THUNK __ZN14IOAudio2Device12_ioa2Slot5e0EPvy, 0xd1d8, 0x0986, 0xfff0, 0xffff
// 0x5e8 requestStreamFormatChange @ 0xfffffff00986d1e8
IOA2_THUNK __ZN14IOAudio2Device25requestStreamFormatChangeEjP14IOAudio2Formaty, 0xd1e8, 0x0986, 0xfff0, 0xffff
// 0x5f0 setStreamActive @ 0xfffffff00986d1f8
IOA2_THUNK __ZN14IOAudio2Device15setStreamActiveEjj, 0xd1f8, 0x0986, 0xfff0, 0xffff
// 0x5f8 exchangeData @ 0xfffffff00986d204
IOA2_THUNK __ZN14IOAudio2Device12exchangeDataEjjj, 0xd204, 0x0986, 0xfff0, 0xffff
// 0x600 setClientDescription @ 0xfffffff00986d214
IOA2_THUNK __ZN14IOAudio2Device20setClientDescriptionEyx, 0xd214, 0x0986, 0xfff0, 0xffff
// 0x608 getIOBufferForStream @ 0xfffffff00986d220
IOA2_THUNK __ZN14IOAudio2Device20getIOBufferForStreamEjPjPP18IOMemoryDescriptor, 0xd220, 0x0986, 0xfff0, 0xffff
// 0x610 getDataExchangeBlock @ 0xfffffff00986d230
IOA2_THUNK __ZN14IOAudio2Device20getDataExchangeBlockEjPjPP18IOMemoryDescriptor, 0xd230, 0x0986, 0xfff0, 0xffff
// 0x618 getBlockControlBuffer @ 0xfffffff00986d240
IOA2_THUNK __ZN14IOAudio2Device21getBlockControlBufferEjPjPP18IOMemoryDescriptor, 0xd240, 0x0986, 0xfff0, 0xffff
// 0x620 performConfigChange @ 0xfffffff00986d250
IOA2_THUNK __ZN14IOAudio2Device19performConfigChangeEP20IOAudio2Notification, 0xd250, 0x0986, 0xfff0, 0xffff
