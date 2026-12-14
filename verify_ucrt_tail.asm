0x1002dab80: adrp     x8, #0x1003d2000  ; page 0x1003d2000
0x1002dab84: add      x8, x8, #0x178  ; c@"(Z?"
0x1002dab88: ldr      x2, [x8]  ; -> cf@"imei"
0x1002dab8c: mov      x0, x26
0x1002dab90: bl       #0x1003515a0  ; objc_msgSend$objectForKeyedSubscript:  ; _verify_ucrt+0x558
0x1002dab94: mov      x29, x29
0x1002dab98: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x560
0x1002dab9c: str      x0, [sp, #0x60]
0x1002daba0: adrp     x8, #0x1003d2000  ; page 0x1003d2000
0x1002daba4: add      x8, x8, #0x180  ; c@"HZ?"
0x1002daba8: ldr      x2, [x8]  ; -> cf@"ime2"
0x1002dabac: str      x26, [sp, #0x30]
0x1002dabb0: mov      x0, x26
0x1002dabb4: bl       #0x1003515a0  ; objc_msgSend$objectForKeyedSubscript:  ; _verify_ucrt+0x57c
0x1002dabb8: mov      x29, x29
0x1002dabbc: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x584
0x1002dabc0: str      x0, [sp, #0x58]
0x1002dabc4: adrp     x28, #0x1003fb000  ; page 0x1003fb000
0x1002dabc8: ldr      x0, [x28, #0x40]  ; -> _OBJC_CLASS_$_GestaltHlpr+0x0
0x1002dabcc: bl       #0x1003508a0  ; objc_msgSend$getSharedInstance  ; _verify_ucrt+0x594
0x1002dabd0: mov      x29, x29
0x1002dabd4: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x59c
0x1002dabd8: mov      x23, x0
0x1002dabdc: adrp     x2, #0x1003ed000  ; page 0x1003ed000
0x1002dabe0: add      x2, x2, #0x5c8  ; cf@"SerialNumber"
0x1002dabe4: bl       #0x10034fdc0  ; objc_msgSend$copyAnswer:  ; _verify_ucrt+0x5ac
0x1002dabe8: str      x0, [sp, #0x88]
0x1002dabec: mov      x0, x23
0x1002dabf0: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x5b8
0x1002dabf4: str      x27, [sp, #0x80]
0x1002dabf8: mov      x0, x27
0x1002dabfc: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x5c4
0x1002dac00: mov      x29, x29
0x1002dac04: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x5cc
0x1002dac08: cbz      x0, #0x1002db15c
0x1002dac0c: mov      x23, x0
0x1002dac10: ldr      x27, [sp, #0x88]
0x1002dac14: mov      x0, x27
0x1002dac18: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x5e0
0x1002dac1c: mov      x29, x29
0x1002dac20: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x5e8
0x1002dac24: cbz      x0, #0x1002db154
0x1002dac28: mov      x26, x0
0x1002dac2c: mov      x0, x27
0x1002dac30: ldr      x2, [sp, #0x80]
0x1002dac34: bl       #0x100350ea0  ; objc_msgSend$isEqualToString:  ; _verify_ucrt+0x5fc
0x1002dac38: mov      x27, x0
0x1002dac3c: mov      x0, x26
0x1002dac40: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x608
0x1002dac44: mov      x0, x23
0x1002dac48: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x610
0x1002dac4c: tbz      w27, #0, #0x1002db15c
0x1002dac50: ldr      x0, [x28, #0x40]  ; -> _OBJC_CLASS_$_GestaltHlpr+0x0
0x1002dac54: bl       #0x1003508a0  ; objc_msgSend$getSharedInstance  ; _verify_ucrt+0x61c
0x1002dac58: mov      x29, x29
0x1002dac5c: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x624
0x1002dac60: mov      x23, x0
0x1002dac64: adrp     x2, #0x1003ed000  ; page 0x1003ed000
0x1002dac68: add      x2, x2, #0x608  ; cf@"UniqueDeviceID"
0x1002dac6c: bl       #0x10034fdc0  ; objc_msgSend$copyAnswer:  ; _verify_ucrt+0x634
0x1002dac70: str      x0, [sp, #0x70]
0x1002dac74: mov      x0, x23
0x1002dac78: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x640
0x1002dac7c: ldr      x0, [sp, #0x78]
0x1002dac80: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x648
0x1002dac84: mov      x29, x29
0x1002dac88: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x650
0x1002dac8c: cbz      x0, #0x1002db1d8
0x1002dac90: mov      x23, x0
0x1002dac94: ldr      x27, [sp, #0x70]
0x1002dac98: mov      x0, x27
0x1002dac9c: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x664
0x1002daca0: mov      x29, x29
0x1002daca4: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x66c
0x1002daca8: cbz      x0, #0x1002db1d0
0x1002dacac: mov      x26, x0
0x1002dacb0: mov      x0, x27
0x1002dacb4: ldr      x2, [sp, #0x78]
0x1002dacb8: bl       #0x100350ea0  ; objc_msgSend$isEqualToString:  ; _verify_ucrt+0x680
0x1002dacbc: mov      x27, x0
0x1002dacc0: mov      x0, x26
0x1002dacc4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x68c
0x1002dacc8: mov      x0, x23
0x1002daccc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x694
0x1002dacd0: tbz      w27, #0, #0x1002db1d8
0x1002dacd4: orr      w8, w22, w19
0x1002dacd8: tbz      w8, #0, #0x1002db21c
0x1002dacdc: ldr      x0, [sp, #0x68]
0x1002dace0: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x6a8
0x1002dace4: mov      x29, x29
0x1002dace8: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x6b0
0x1002dacec: mov      x22, x0
0x1002dacf0: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x6b8
0x1002dacf4: cbz      x22, #0x1002db254
0x1002dacf8: ldr      x0, [x28, #0x40]  ; -> _OBJC_CLASS_$_GestaltHlpr+0x0
0x1002dacfc: bl       #0x1003508a0  ; objc_msgSend$getSharedInstance  ; _verify_ucrt+0x6c4
0x1002dad00: mov      x29, x29
0x1002dad04: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x6cc
0x1002dad08: mov      x22, x0
0x1002dad0c: adrp     x2, #0x1003ed000  ; page 0x1003ed000
0x1002dad10: add      x2, x2, #0x648  ; cf@"MobileEquipmentIdentifier"
0x1002dad14: bl       #0x10034fdc0  ; objc_msgSend$copyAnswer:  ; _verify_ucrt+0x6dc
0x1002dad18: mov      x26, x0
0x1002dad1c: mov      x0, x22
0x1002dad20: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x6e8
0x1002dad24: mov      x0, x26
0x1002dad28: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0x6f0
0x1002dad2c: mov      x29, x29
0x1002dad30: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x6f8
0x1002dad34: cbz      x0, #0x1002dad58
0x1002dad38: mov      x22, x0
0x1002dad3c: mov      x0, x26
0x1002dad40: ldr      x2, [sp, #0x68]
0x1002dad44: bl       #0x100350ea0  ; objc_msgSend$isEqualToString:  ; _verify_ucrt+0x70c
0x1002dad48: mov      x23, x0
0x1002dad4c: mov      x0, x22
0x1002dad50: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x718
0x1002dad54: tbnz     w23, #0, #0x1002db258
0x1002dad58: str      x26, [sp, #0x28]
0x1002dad5c: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002dad60: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002dad64: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002dad68: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002dad6c: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002dad70: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002dad74: add      x5, x5, #0x668  ; cf@"Invalid MEID."
0x1002dad78: mov      w1, #0xd81
0x1002dad7c: mov      x3, #-1
0x1002dad80: mov      x4, #0
0x1002dad84: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0x74c
0x1002dad88: mov      x29, x29
0x1002dad8c: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x754
0x1002dad90: str      x0, [sp, #0x10]
0x1002dad94: mov      x0, x21
0x1002dad98: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x760
0x1002dad9c: b        #0x1002db1a4
0x1002dada0: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002dada4: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002dada8: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002dadac: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002dadb0: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002dadb4: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002dadb8: add      x5, x5, #0x588  ; cf@"Failed to load UCRT root CA certificate."
0x1002dadbc: mov      w1, #0xd4b
0x1002dadc0: mov      x3, #-1
0x1002dadc4: mov      x4, x23
0x1002dadc8: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0x790
0x1002dadcc: mov      x29, x29
0x1002dadd0: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x798
0x1002dadd4: mov      x21, x0
0x1002dadd8: mov      x0, x23
0x1002daddc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x7a4
0x1002dade0: b        #0x1002dae2c
0x1002dade4: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002dade8: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002dadec: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002dadf0: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002dadf4: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002dadf8: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002dadfc: add      x5, x5, #0x548  ; cf@"Failed to create intermediate certificate from pem data."
0x1002dae00: mov      w1, #0xd32
0x1002dae04: mov      x3, #-1
0x1002dae08: mov      x4, x23
0x1002dae0c: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0x7d4
0x1002dae10: mov      x29, x29
0x1002dae14: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x7dc
0x1002dae18: mov      x21, x0
0x1002dae1c: mov      x0, x23
0x1002dae20: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x7e8
0x1002dae24: str      xzr, [sp, #0x40]
0x1002dae28: str      xzr, [sp, #0x90]
0x1002dae2c: stp      xzr, xzr, [sp, #0x30]
0x1002dae30: str      xzr, [sp, #0x88]
0x1002dae34: str      xzr, [sp, #0x70]
0x1002dae38: stp      xzr, xzr, [sp, #0x20]
0x1002dae3c: str      xzr, [sp, #0x18]
0x1002dae40: mov      x23, #0
0x1002dae44: mov      x26, #0
0x1002dae48: mov      x28, #0
0x1002dae4c: stp      xzr, xzr, [sp, #0x78]
0x1002dae50: stp      xzr, xzr, [sp, #0x60]
0x1002dae54: str      xzr, [sp, #0x58]
0x1002dae58: mov      x19, #0
0x1002dae5c: mov      x22, #0
0x1002dae60: mov      w8, #1
0x1002dae64: mov      w27, #3
0x1002dae68: mov      w9, #1
0x1002dae6c: ldr      x10, [sp, #0xa0]
0x1002dae70: cbz      x10, #0x1002dae8c
0x1002dae74: cbz      w8, #0x1002dae8c
0x1002dae78: cbz      w9, #0x1002dae8c
0x1002dae7c: mov      x0, x21
0x1002dae80: bl       #0x10034f02c  ; __merge_dict_cb.cold.1+0xe6c  ; _verify_ucrt+0x848
0x1002dae84: ldr      x8, [sp, #0xa0]
0x1002dae88: str      x21, [x8]
0x1002dae8c: cbz      x25, #0x1002dae98
0x1002dae90: mov      x0, x25
0x1002dae94: bl       #0x10034e29c  ; __merge_dict_cb.cold.1+0xdc  ; _verify_ucrt+0x85c
0x1002dae98: ldr      x0, [sp, #0x90]
0x1002dae9c: cbz      x0, #0x1002daea4
0x1002daea0: bl       #0x10034e29c  ; __merge_dict_cb.cold.1+0xdc  ; _verify_ucrt+0x868
0x1002daea4: ldr      x0, [sp, #0x38]
0x1002daea8: cbz      x0, #0x1002daeb0
0x1002daeac: bl       #0x10034e29c  ; __merge_dict_cb.cold.1+0xdc  ; _verify_ucrt+0x874
0x1002daeb0: ldr      x0, [sp, #0x98]
0x1002daeb4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x87c
0x1002daeb8: mov      x0, x24
0x1002daebc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x884
0x1002daec0: mov      x0, x22
0x1002daec4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x88c
0x1002daec8: mov      x0, x19
0x1002daecc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x894
0x1002daed0: ldr      x0, [sp, #0x58]
0x1002daed4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x89c
0x1002daed8: ldr      x0, [sp, #0x60]
0x1002daedc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8a4
0x1002daee0: ldr      x0, [sp, #0x68]
0x1002daee4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8ac
0x1002daee8: ldr      x0, [sp, #0x78]
0x1002daeec: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8b4
0x1002daef0: ldr      x0, [sp, #0x80]
0x1002daef4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8bc
0x1002daef8: mov      x0, x28
0x1002daefc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8c4
0x1002daf00: mov      x0, x26
0x1002daf04: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8cc
0x1002daf08: mov      x0, x23
0x1002daf0c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8d4
0x1002daf10: ldr      x0, [sp, #0x18]
0x1002daf14: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8dc
0x1002daf18: ldr      x0, [sp, #0x20]
0x1002daf1c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8e4
0x1002daf20: ldr      x0, [sp, #0x28]
0x1002daf24: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8ec
0x1002daf28: ldr      x0, [sp, #0x70]
0x1002daf2c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8f4
0x1002daf30: ldr      x0, [sp, #0x88]
0x1002daf34: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x8fc
0x1002daf38: ldr      x0, [sp, #0x30]
0x1002daf3c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x904
0x1002daf40: mov      x0, x21
0x1002daf44: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x90c
0x1002daf48: ldr      x0, [sp, #0x40]
0x1002daf4c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x914
0x1002daf50: ldr      x0, [sp, #0x48]
0x1002daf54: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x91c
0x1002daf58: mov      x0, x20
0x1002daf5c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x924
0x1002daf60: ldr      x0, [sp, #0x50]
0x1002daf64: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x92c
0x1002daf68: mov      x0, x27
0x1002daf6c: ldp      x29, x30, [sp, #0x140]
0x1002daf70: ldp      x20, x19, [sp, #0x130]
0x1002daf74: ldp      x22, x21, [sp, #0x120]
0x1002daf78: ldp      x24, x23, [sp, #0x110]
0x1002daf7c: ldp      x26, x25, [sp, #0x100]
0x1002daf80: ldp      x28, x27, [sp, #0xf0]
0x1002daf84: add      sp, sp, #0x150
0x1002daf88: retab    
0x1002daf8c: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002daf90: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002daf94: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002daf98: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002daf9c: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002dafa0: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002dafa4: add      x5, x5, #0x568  ; cf@"Failed to load UCRT intermediate CA certificate."
0x1002dafa8: mov      w1, #0xd3c
0x1002dafac: mov      x3, #-1
0x1002dafb0: mov      x4, x26
0x1002dafb4: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0x97c
0x1002dafb8: mov      x29, x29
0x1002dafbc: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x984
0x1002dafc0: mov      x21, x0
0x1002dafc4: mov      x0, x26
0x1002dafc8: b        #0x1002dae20
0x1002dafcc: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002dafd0: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002dafd4: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002dafd8: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002dafdc: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002dafe0: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002dafe4: add      x5, x5, #0x8e8  ; cf@"Failed to create certificate from pem data."
0x1002dafe8: mov      w1, #0xd51
0x1002dafec: mov      x3, #-1
0x1002daff0: mov      x4, x26
0x1002daff4: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0x9bc
0x1002daff8: mov      x29, x29
0x1002daffc: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0x9c4
0x1002db000: mov      x21, x0
0x1002db004: mov      x0, x26
0x1002db008: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0x9d0
0x1002db00c: b        #0x1002db058
0x1002db010: str      x27, [sp, #0x40]
0x1002db014: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db018: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db01c: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db020: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db024: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db028: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002db02c: add      x5, x5, #0x8e8  ; cf@"Failed to create certificate from pem data."
0x1002db030: mov      w1, #0xd42
0x1002db034: mov      x3, #-1
0x1002db038: mov      x4, x23
0x1002db03c: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xa04
0x1002db040: mov      x29, x29
0x1002db044: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xa0c
0x1002db048: mov      x21, x0
0x1002db04c: mov      x0, x23
0x1002db050: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xa18
0x1002db054: str      xzr, [sp, #0x90]
0x1002db058: stp      xzr, xzr, [sp, #0x30]
0x1002db05c: str      xzr, [sp, #0x88]
0x1002db060: str      xzr, [sp, #0x70]
0x1002db064: stp      xzr, xzr, [sp, #0x20]
0x1002db068: str      xzr, [sp, #0x18]
0x1002db06c: mov      x23, #0
0x1002db070: mov      x26, #0
0x1002db074: b        #0x1002dae4c
0x1002db078: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db07c: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db080: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db084: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db088: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db08c: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002db090: add      x5, x5, #0xb28  ; cf@"Failed to verify UCRT."
0x1002db094: mov      w1, #0xd58
0x1002db098: mov      x3, #-1
0x1002db09c: mov      x4, x23
0x1002db0a0: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xa68
0x1002db0a4: mov      x29, x29
0x1002db0a8: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xa70
0x1002db0ac: mov      x21, x0
0x1002db0b0: mov      x0, x23
0x1002db0b4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xa7c
0x1002db0b8: stp      xzr, xzr, [sp, #0x28]
0x1002db0bc: stp      xzr, xzr, [sp, #0x80]
0x1002db0c0: stp      xzr, xzr, [sp, #0x70]
0x1002db0c4: stp      xzr, xzr, [sp, #0x18]
0x1002db0c8: mov      x23, #0
0x1002db0cc: mov      x26, #0
0x1002db0d0: mov      x28, #0
0x1002db0d4: stp      xzr, xzr, [sp, #0x60]
0x1002db0d8: str      xzr, [sp, #0x58]
0x1002db0dc: mov      x19, #0
0x1002db0e0: mov      x22, #0
0x1002db0e4: mov      w8, #1
0x1002db0e8: mov      w27, #4
0x1002db0ec: b        #0x1002dae68
0x1002db0f0: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db0f4: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db0f8: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db0fc: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db100: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db104: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002db108: add      x5, x5, #0x5a8  ; cf@"Failed to query UCRT device identifiers."
0x1002db10c: mov      w1, #0xd67
0x1002db110: mov      x3, #-1
0x1002db114: mov      x4, x21
0x1002db118: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xae0
0x1002db11c: mov      x29, x29
0x1002db120: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xae8
0x1002db124: str      x0, [sp, #0x10]
0x1002db128: mov      x0, x21
0x1002db12c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xaf4
0x1002db130: stp      xzr, xzr, [sp, #0x28]
0x1002db134: stp      xzr, xzr, [sp, #0x80]
0x1002db138: stp      xzr, xzr, [sp, #0x70]
0x1002db13c: stp      xzr, xzr, [sp, #0x18]
0x1002db140: mov      x23, #0
0x1002db144: mov      x28, #0
0x1002db148: stp      xzr, xzr, [sp, #0x60]
0x1002db14c: str      xzr, [sp, #0x58]
0x1002db150: b        #0x1002db1b8
0x1002db154: mov      x0, x23
0x1002db158: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xb20
0x1002db15c: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db160: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db164: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db168: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db16c: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db170: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002db174: add      x5, x5, #0x5e8  ; cf@"Invalid Serial."
0x1002db178: mov      w1, #0xd73
0x1002db17c: mov      x3, #-1
0x1002db180: mov      x4, #0
0x1002db184: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xb4c
0x1002db188: mov      x29, x29
0x1002db18c: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xb54
0x1002db190: str      x0, [sp, #0x10]
0x1002db194: mov      x0, x21
0x1002db198: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xb60
0x1002db19c: str      xzr, [sp, #0x70]
0x1002db1a0: str      xzr, [sp, #0x28]
0x1002db1a4: str      xzr, [sp, #0x20]
0x1002db1a8: str      xzr, [sp, #0x18]
0x1002db1ac: mov      x23, #0
0x1002db1b0: mov      x26, #0
0x1002db1b4: mov      x28, #0
0x1002db1b8: mov      x19, #0
0x1002db1bc: mov      x22, #0
0x1002db1c0: mov      w8, #1
0x1002db1c4: mov      w27, #5
0x1002db1c8: ldr      x21, [sp, #0x10]
0x1002db1cc: b        #0x1002dae68
0x1002db1d0: mov      x0, x23
0x1002db1d4: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xb9c
0x1002db1d8: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db1dc: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db1e0: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db1e4: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db1e8: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db1ec: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002db1f0: add      x5, x5, #0x628  ; cf@"Invalid UDID."
0x1002db1f4: mov      w1, #0xd79
0x1002db1f8: mov      x3, #-1
0x1002db1fc: mov      x4, #0
0x1002db200: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xbc8
0x1002db204: mov      x29, x29
0x1002db208: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xbd0
0x1002db20c: str      x0, [sp, #0x10]
0x1002db210: mov      x0, x21
0x1002db214: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xbdc
0x1002db218: b        #0x1002db1a0
0x1002db21c: stp      xzr, xzr, [sp, #0x20]
0x1002db220: str      xzr, [sp, #0x18]
0x1002db224: mov      x23, #0
0x1002db228: mov      x26, #0
0x1002db22c: mov      x28, #0
0x1002db230: mov      x19, #0
0x1002db234: mov      x22, #0
0x1002db238: ldr      w8, [sp, #0x10]
0x1002db23c: cmp      w8, #0xf
0x1002db240: cset     w8, eq
0x1002db244: cset     w9, ne
0x1002db248: mov      w10, #1
0x1002db24c: cinc     x27, x10, eq
0x1002db250: b        #0x1002dae6c
0x1002db254: mov      x26, #0
0x1002db258: ldr      x0, [sp, #0x60]
0x1002db25c: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0xc24
0x1002db260: mov      x29, x29
0x1002db264: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xc2c
0x1002db268: mov      x22, x0
0x1002db26c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xc34
0x1002db270: str      x26, [sp, #0x28]
0x1002db274: cbz      x22, #0x1002db320
0x1002db278: ldr      x0, [x28, #0x40]
0x1002db27c: bl       #0x1003508a0  ; objc_msgSend$getSharedInstance  ; _verify_ucrt+0xc44
0x1002db280: mov      x29, x29
0x1002db284: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xc4c
0x1002db288: mov      x22, x0
0x1002db28c: adrp     x2, #0x1003ed000  ; page 0x1003ed000
0x1002db290: add      x2, x2, #0x48  ; cf@"InternationalMobileEquipmentIdentity"
0x1002db294: bl       #0x10034fdc0  ; objc_msgSend$copyAnswer:  ; _verify_ucrt+0xc5c
0x1002db298: mov      x26, x0
0x1002db29c: mov      x0, x22
0x1002db2a0: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xc68
0x1002db2a4: mov      x0, x26
0x1002db2a8: bl       #0x100002480  ; _isNSString+0x0  ; _verify_ucrt+0xc70
0x1002db2ac: mov      x29, x29
0x1002db2b0: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xc78
0x1002db2b4: cbz      x0, #0x1002db2d8
0x1002db2b8: mov      x22, x0
0x1002db2bc: mov      x0, x26
0x1002db2c0: ldr      x2, [sp, #0x60]
0x1002db2c4: bl       #0x100350ea0  ; objc_msgSend$isEqualToString:  ; _verify_ucrt+0xc8c
0x1002db2c8: mov      x23, x0
0x1002db2cc: mov      x0, x22
0x1002db2d0: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xc98
0x1002db2d4: tbnz     w23, #0, #0x1002db324
0x1002db2d8: str      x26, [sp, #0x20]
0x1002db2dc: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002db2e0: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002db2e4: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002db2e8: adrp     x0, #0x1003b5000  ; page 0x1003b5000
0x1002db2ec: add      x0, x0, #0x5dc  ; c@"verify_ucrt"
0x1002db2f0: adrp     x5, #0x1003ed000  ; page 0x1003ed000
0x1002db2f4: add      x5, x5, #0x688  ; cf@"Invalid IMEI."
0x1002db2f8: mov      w1, #0xd89
0x1002db2fc: mov      x3, #-1
0x1002db300: mov      x4, #0
0x1002db304: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _verify_ucrt+0xccc
0x1002db308: mov      x29, x29
0x1002db30c: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _verify_ucrt+0xcd4
0x1002db310: str      x0, [sp, #0x10]
0x1002db314: mov      x0, x21
0x1002db318: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _verify_ucrt+0xce0
0x1002db31c: b        #0x1002db1a8