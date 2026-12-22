0x10031125c: pacibsp  
0x100311260: sub      sp, sp, #0x40
0x100311264: stp      x22, x21, [sp, #0x10]
0x100311268: stp      x20, x19, [sp, #0x20]
0x10031126c: stp      x29, x30, [sp, #0x30]
0x100311270: add      x29, sp, #0x30
0x100311274: mov      x19, x2
0x100311278: sub      w16, w0, #1
0x10031127c: cmp      w16, #0xe
0x100311280: b.hi     #0x1003113c4
0x100311284: cmp      x16, #0xe
0x100311288: csel     x16, x16, xzr, ls
0x10031128c: adrp     x17, #0x100006000  ; page 0x100006000
0x100311290: add      x17, x17, #0x580  ; ___Block_byref_object_dispose_+0x8
0x100311294: ldrsw    x16, [x17, x16, lsl #2]
0x100311298: adr      x17, #0x100311298  ; _copyRootCertificate+0x3c
0x10031129c: add      x16, x17, x16
0x1003112a0: br       x16
0x1003112a4: adrp     x8, #0x100357000  ; page 0x100357000
0x1003112a8: add      x8, x8, #0x140  ; _BAAUCRTRootCAPEM+0x0
0x1003112ac: adrp     x9, #0x100358000  ; page 0x100358000
0x1003112b0: add      x9, x9, #0xec8  ; _QABAAUCRTRootCAPEM+0x0
0x1003112b4: cmp      w1, #0
0x1003112b8: csel     x20, x9, x8, ne
0x1003112bc: adrp     x8, #0x100359000  ; page 0x100359000
0x1003112c0: add      x8, x8, #0x1dc  ; _QABAAUCRTRootCAPEMLen+0x0
0x1003112c4: adrp     x9, #0x100357000  ; page 0x100357000
0x1003112c8: add      x9, x9, #0x458  ; _BAAUCRTRootCAPEMLen+0x0
0x1003112cc: b        #0x100311524
0x1003112d0: adrp     x8, #0x100354000  ; page 0x100354000
0x1003112d4: add      x8, x8, #0xb9c  ; _RepairModeUCRTRootCAPEM+0x0
0x1003112d8: adrp     x9, #0x100356000  ; page 0x100356000
0x1003112dc: add      x9, x9, #0xdf0  ; _QARepairModeUCRTRootCAPEM+0x0
0x1003112e0: cmp      w1, #0
0x1003112e4: csel     x20, x9, x8, ne
0x1003112e8: adrp     x8, #0x100357000  ; page 0x100357000
0x1003112ec: add      x8, x8, #0x13c  ; _QARepairModeUCRTRootCAPEMLen+0x0
0x1003112f0: adrp     x9, #0x100354000  ; page 0x100354000
0x1003112f4: add      x9, x9, #0xec8  ; _RepairModeUCRTRootCAPEMLen+0x0
0x1003112f8: b        #0x100311524
0x1003112fc: adrp     x8, #0x100359000  ; page 0x100359000
0x100311300: add      x8, x8, #0xd48  ; _iPhoneDeviceCAPEM+0x0
0x100311304: adrp     x9, #0x10035a000  ; page 0x10035a000
0x100311308: add      x9, x9, #0xbcc  ; _QAIphoneDeviceCAPEM+0x0
0x10031130c: cmp      w1, #0
0x100311310: csel     x20, x9, x8, ne
0x100311314: adrp     x8, #0x10035b000  ; page 0x10035b000
0x100311318: add      x8, x8, #0xb60  ; _QAIphoneDeviceCAPEMLen+0x0
0x10031131c: adrp     x9, #0x10035a000  ; page 0x10035a000
0x100311320: add      x9, x9, #0x328  ; _iPhoneDeviceCAPEMLen+0x0
0x100311324: b        #0x100311524
0x100311328: adrp     x8, #0x100354000  ; page 0x100354000
0x10031132c: add      x8, x8, #0x52c  ; _BAAASMFiOSRootCAPEM+0x0
0x100311330: adrp     x9, #0x100353000  ; page 0x100353000
0x100311334: add      x9, x9, #0x920  ; _QABAAASMFiOSRootCAPEM+0x0
0x100311338: cmp      w1, #0
0x10031133c: csel     x20, x9, x8, ne
0x100311340: adrp     x8, #0x100353000  ; page 0x100353000
0x100311344: add      x8, x8, #0xc08  ; _QABAAASMFiOSRootCAPEMLen+0x0
0x100311348: adrp     x9, #0x100354000  ; page 0x100354000
0x10031134c: add      x9, x9, #0x86c  ; _BAAASMFiOSRootCAPEMLen+0x0
0x100311350: b        #0x100311524
0x100311354: adrp     x8, #0x100353000  ; page 0x100353000
0x100311358: add      x8, x8, #0xf48  ; _iPhoneActivationPEM+0x0
0x10031135c: adrp     x9, #0x100354000  ; page 0x100354000
0x100311360: add      x9, x9, #0xecc  ; _QAIphoneActivationPEM+0x0
0x100311364: cmp      w1, #0
0x100311368: csel     x20, x9, x8, ne
0x10031136c: adrp     x8, #0x100355000  ; page 0x100355000
0x100311370: add      x8, x8, #0xe44  ; _QAIphoneActivationPEMLen+0x0
0x100311374: adrp     x9, #0x100354000  ; page 0x100354000
0x100311378: add      x9, x9, #0x528  ; _iPhoneActivationPEMLen+0x0
0x10031137c: b        #0x100311524
0x100311380: adrp     x8, #0x100356000  ; page 0x100356000
0x100311384: add      x8, x8, #0xdec  ; _RaptorActivationPEMLen+0x0
0x100311388: ldr      w21, [x8]
0x10031138c: adrp     x20, #0x100356000  ; page 0x100356000
0x100311390: add      x20, x20, #0x990  ; _RaptorActivationPEM+0x0
0x100311394: b        #0x10031152c
0x100311398: adrp     x8, #0x10035a000  ; page 0x10035a000
0x10031139c: add      x8, x8, #0x8e4  ; _BAAMFiRootCAPEM+0x0
0x1003113a0: adrp     x9, #0x100359000  ; page 0x100359000
0x1003113a4: add      x9, x9, #0x6c0  ; _QABAAMFiRootCAPEM+0x0
0x1003113a8: cmp      w1, #0
0x1003113ac: csel     x20, x9, x8, ne
0x1003113b0: adrp     x8, #0x100359000  ; page 0x100359000
0x1003113b4: add      x8, x8, #0x9d4  ; _QABAAMFiRootCAPEMLen+0x0
0x1003113b8: adrp     x9, #0x10035a000  ; page 0x10035a000
0x1003113bc: add      x9, x9, #0xbc8  ; _BAAMFiRootCAPEMLen+0x0
0x1003113c0: b        #0x100311524
0x1003113c4: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1003113c8: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1003113cc: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1003113d0: str      x0, [sp]
0x1003113d4: adrp     x0, #0x1003ba000  ; page 0x1003ba000
0x1003113d8: add      x0, x0, #0x78e  ; c@"copyRootCertificate"
0x1003113dc: adrp     x5, #0x1003ef000  ; page 0x1003ef000
0x1003113e0: add      x5, x5, #0xfa8  ; cf@"Invalid certificate type: %d"
0x1003113e4: mov      w1, #0xb0
0x1003113e8: mov      x3, #-1
0x1003113ec: mov      x4, #0
0x1003113f0: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _copyRootCertificate+0x194
0x1003113f4: mov      x29, x29
0x1003113f8: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _copyRootCertificate+0x19c
0x1003113fc: cbnz     x0, #0x10031158c
0x100311400: mov      w21, #0
0x100311404: mov      x20, #0
0x100311408: b        #0x10031152c
0x10031140c: adrp     x8, #0x100353000  ; page 0x100353000
0x100311410: add      x8, x8, #0xc0c  ; _BAAVMRootCAPEM+0x0
0x100311414: adrp     x9, #0x100359000  ; page 0x100359000
0x100311418: add      x9, x9, #0x1e0  ; _QABAAVMRootCAPEM+0x0
0x10031141c: cmp      w1, #0
0x100311420: csel     x20, x9, x8, ne
0x100311424: adrp     x8, #0x100359000  ; page 0x100359000
0x100311428: add      x8, x8, #0x42c  ; _QABAAVMRootCAPEMLen+0x0
0x10031142c: adrp     x9, #0x100353000  ; page 0x100353000
0x100311430: add      x9, x9, #0xf3c  ; _BAAVMRootCAPEMLen+0x0
0x100311434: b        #0x100311524
0x100311438: adrp     x8, #0x100356000  ; page 0x100356000
0x10031143c: add      x8, x8, #0x6a8  ; _UCRTRootCAPEM+0x0
0x100311440: adrp     x9, #0x100358000  ; page 0x100358000
0x100311444: add      x9, x9, #0xb50  ; _QAUCRTRootCAP384PEM+0x0
0x100311448: cmp      w1, #0
0x10031144c: csel     x20, x9, x8, ne
0x100311450: adrp     x8, #0x100358000  ; page 0x100358000
0x100311454: add      x8, x8, #0xec4  ; _QAUCRTRootCAP384PEMLen+0x0
0x100311458: b        #0x1003114d8
0x10031145c: adrp     x8, #0x100354000  ; page 0x100354000
0x100311460: add      x8, x8, #0x870  ; _BAASCRTRootCAPEM+0x0
0x100311464: adrp     x9, #0x10035a000  ; page 0x10035a000
0x100311468: add      x9, x9, #0x32c  ; _QABAASCRTRootCAPEM+0x0
0x10031146c: cmp      w1, #0
0x100311470: csel     x20, x9, x8, ne
0x100311474: adrp     x8, #0x10035a000  ; page 0x10035a000
0x100311478: add      x8, x8, #0x620  ; _QABAASCRTRootCAPEMLen+0x0
0x10031147c: adrp     x9, #0x100354000  ; page 0x100354000
0x100311480: add      x9, x9, #0xb90  ; _BAASCRTRootCAPEMLen+0x0
0x100311484: b        #0x100311524
0x100311488: adrp     x8, #0x100356000  ; page 0x100356000
0x10031148c: add      x8, x8, #0x698  ; _FactoryUCRTRootCAPEMLen+0x0
0x100311490: ldr      w21, [x8]  ; -> __mh_execute_header+0x826
0x100311494: adrp     x20, #0x100355000  ; page 0x100355000
0x100311498: add      x20, x20, #0xe70  ; _FactoryUCRTRootCAPEM+0x0
0x10031149c: b        #0x10031152c
0x1003114a0: adrp     x8, #0x100358000  ; page 0x100358000
0x1003114a4: add      x8, x8, #0x6d0  ; _iPhoneCAPEMLen+0x0
0x1003114a8: ldr      w21, [x8]
0x1003114ac: adrp     x20, #0x100357000  ; page 0x100357000
0x1003114b0: add      x20, x20, #0x45c  ; _iPhoneCAPEM+0x0
0x1003114b4: b        #0x10031152c
0x1003114b8: adrp     x8, #0x100356000  ; page 0x100356000
0x1003114bc: add      x8, x8, #0x6a8  ; _UCRTRootCAPEM+0x0
0x1003114c0: adrp     x9, #0x100359000  ; page 0x100359000
0x1003114c4: add      x9, x9, #0x430  ; _QAUCRTRootCAPEM+0x0
0x1003114c8: cmp      w1, #0
0x1003114cc: csel     x20, x9, x8, ne
0x1003114d0: adrp     x8, #0x100359000  ; page 0x100359000
0x1003114d4: add      x8, x8, #0x6bc  ; _QAUCRTRootCAPEMLen+0x0
0x1003114d8: adrp     x9, #0x100356000  ; page 0x100356000
0x1003114dc: add      x9, x9, #0x98c  ; _UCRTRootCAPEMLen+0x0
0x1003114e0: b        #0x100311524
0x1003114e4: adrp     x8, #0x100358000  ; page 0x100358000
0x1003114e8: add      x8, x8, #0xb4c  ; _RaptorDeviceCAPEMLen+0x0
0x1003114ec: ldr      w21, [x8]
0x1003114f0: adrp     x20, #0x100358000  ; page 0x100358000
0x1003114f4: add      x20, x20, #0x6d4  ; _RaptorDeviceCAPEM+0x0
0x1003114f8: b        #0x10031152c
0x1003114fc: adrp     x8, #0x10035b000  ; page 0x10035b000
0x100311500: add      x8, x8, #0xb64  ; _UCRTSubCAPEM+0x0
0x100311504: adrp     x9, #0x10035a000  ; page 0x10035a000
0x100311508: add      x9, x9, #0x650  ; _QAUCRTSubCAPEM+0x0
0x10031150c: cmp      w1, #0
0x100311510: csel     x20, x9, x8, ne
0x100311514: adrp     x8, #0x10035a000  ; page 0x10035a000
0x100311518: add      x8, x8, #0x8e0  ; _QAUCRTSubCAPEMLen+0x0
0x10031151c: adrp     x9, #0x10035b000  ; page 0x10035b000
0x100311520: add      x9, x9, #0xe78  ; _UCRTSubCAPEMLen+0x0
0x100311524: csel     x8, x8, x9, ne
0x100311528: ldr      w21, [x8]
0x10031152c: adrp     x8, #0x1003fb000  ; page 0x1003fb000
0x100311530: ldr      x0, [x8, #0x128]  ; -> __mh_execute_header+0x18c
0x100311534: bl       #0x10034ef0c  ; __merge_dict_cb.cold.1+0xd4c  ; _copyRootCertificate+0x2d8
0x100311538: mov      w3, w21
0x10031153c: mov      x2, x20
0x100311540: mov      w4, #0
0x100311544: bl       #0x100350ae0  ; objc_msgSend$initWithBytesNoCopy:length:freeWhenDone:  ; _copyRootCertificate+0x2e8
0x100311548: cbz      x0, #0x100311558
0x10031154c: mov      x20, x0
0x100311550: mov      x0, #0
0x100311554: b        #0x1003115a4
0x100311558: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x10031155c: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x100311560: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x100311564: adrp     x0, #0x1003ba000  ; page 0x1003ba000
0x100311568: add      x0, x0, #0x78e  ; c@"copyRootCertificate"
0x10031156c: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x100311570: add      x5, x5, #0x9c8  ; cf@"Failed to create certificate."
0x100311574: mov      w1, #0xba
0x100311578: mov      x3, #-1
0x10031157c: mov      x4, #0
0x100311580: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _copyRootCertificate+0x324
0x100311584: mov      x29, x29
0x100311588: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _copyRootCertificate+0x32c
0x10031158c: cbz      x19, #0x1003115a0
0x100311590: bl       #0x10034f02c  ; __merge_dict_cb.cold.1+0xe6c  ; _copyRootCertificate+0x334
0x100311594: mov      x20, #0
0x100311598: str      x0, [x19]
0x10031159c: b        #0x1003115a4
0x1003115a0: mov      x20, #0
0x1003115a4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _copyRootCertificate+0x348
0x1003115a8: mov      x0, x20
0x1003115ac: ldp      x29, x30, [sp, #0x30]
0x1003115b0: ldp      x20, x19, [sp, #0x20]
0x1003115b4: ldp      x22, x21, [sp, #0x10]
0x1003115b8: add      sp, sp, #0x40
0x1003115bc: autibsp  
0x1003115c0: eor      x16, x30, x30, lsl #1
0x1003115c4: tbz      x16, #0x3e, #0x1003115cc
0x1003115c8: brk      #0xc471
0x1003115cc: b        #0x10034ef5c