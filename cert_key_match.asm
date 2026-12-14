0x1002d7fe8: pacibsp  
0x1002d7fec: sub      sp, sp, #0x80
0x1002d7ff0: stp      x26, x25, [sp, #0x30]
0x1002d7ff4: stp      x24, x23, [sp, #0x40]
0x1002d7ff8: stp      x22, x21, [sp, #0x50]
0x1002d7ffc: stp      x20, x19, [sp, #0x60]
0x1002d8000: stp      x29, x30, [sp, #0x70]
0x1002d8004: add      x29, sp, #0x70
0x1002d8008: mov      x19, x3
0x1002d800c: mov      x23, x2
0x1002d8010: str      xzr, [sp, #0x28]
0x1002d8014: cbz      x2, #0x1002d8064
0x1002d8018: mov      x24, x1
0x1002d801c: mov      x25, x0
0x1002d8020: cmp      w1, #2
0x1002d8024: b.ne     #0x1002d80b4
0x1002d8028: stp      xzr, xzr, [sp, #0x18]
0x1002d802c: add      x1, sp, #0x20
0x1002d8030: add      x2, sp, #0x18
0x1002d8034: mov      x0, x25
0x1002d8038: bl       #0x100322260  ; _security_copy_system_key+0x0  ; _certificatePublicKeyMatchesSystemPublicKey+0x50
0x1002d803c: mov      x21, x0
0x1002d8040: ldr      x0, [sp, #0x20]
0x1002d8044: bl       #0x10034f01c  ; __merge_dict_cb.cold.1+0xe5c  ; _certificatePublicKeyMatchesSystemPublicKey+0x5c
0x1002d8048: mov      x20, x0
0x1002d804c: ldr      x0, [sp, #0x18]
0x1002d8050: bl       #0x10034f01c  ; __merge_dict_cb.cold.1+0xe5c  ; _certificatePublicKeyMatchesSystemPublicKey+0x68
0x1002d8054: mov      x22, x0
0x1002d8058: cbz      x21, #0x1002d81a0
0x1002d805c: cbz      x20, #0x1002d80bc
0x1002d8060: b        #0x1002d80f8
0x1002d8064: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002d8068: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002d806c: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002d8070: adrp     x0, #0x1003b4000  ; page 0x1003b4000
0x1002d8074: add      x0, x0, #0x4db  ; c@"certificatePublicKeyMatchesSystemPublicKey"
0x1002d8078: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002d807c: add      x5, x5, #0x608  ; cf@"Invalid input."
0x1002d8080: mov      w1, #0xf5
0x1002d8084: mov      x3, #-2
0x1002d8088: mov      x4, #0
0x1002d808c: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _certificatePublicKeyMatchesSystemPublicKey+0xa4
0x1002d8090: mov      x29, x29
0x1002d8094: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _certificatePublicKeyMatchesSystemPublicKey+0xac
0x1002d8098: mov      x22, x0
0x1002d809c: mov      x20, #0
0x1002d80a0: mov      x21, #0
0x1002d80a4: mov      x24, #0
0x1002d80a8: cbnz     x19, #0x1002d8260
0x1002d80ac: mov      w25, #0
0x1002d80b0: b        #0x1002d8270
0x1002d80b4: mov      x22, #0
0x1002d80b8: mov      x21, #0
0x1002d80bc: mov      x26, x22
0x1002d80c0: str      x22, [sp, #0x10]
0x1002d80c4: add      x2, sp, #0x10
0x1002d80c8: mov      x0, x24
0x1002d80cc: mov      x1, x25
0x1002d80d0: bl       #0x100339298  ; _libaks_system_key_get_public+0x0  ; _certificatePublicKeyMatchesSystemPublicKey+0xe8
0x1002d80d4: mov      x29, x29
0x1002d80d8: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _certificatePublicKeyMatchesSystemPublicKey+0xf0
0x1002d80dc: mov      x20, x0
0x1002d80e0: ldr      x0, [sp, #0x10]
0x1002d80e4: bl       #0x10034f01c  ; __merge_dict_cb.cold.1+0xe5c  ; _certificatePublicKeyMatchesSystemPublicKey+0xfc
0x1002d80e8: mov      x22, x0
0x1002d80ec: mov      x0, x26
0x1002d80f0: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _certificatePublicKeyMatchesSystemPublicKey+0x108
0x1002d80f4: cbz      x20, #0x1002d8134
0x1002d80f8: mov      x0, x23
0x1002d80fc: bl       #0x10034e48c  ; __merge_dict_cb.cold.1+0x2cc  ; _certificatePublicKeyMatchesSystemPublicKey+0x114
0x1002d8100: mov      x23, x0
0x1002d8104: cbz      x0, #0x1002d815c
0x1002d8108: add      x1, sp, #0x28
0x1002d810c: mov      x0, x23
0x1002d8110: bl       #0x10034e58c  ; __merge_dict_cb.cold.1+0x3cc  ; _certificatePublicKeyMatchesSystemPublicKey+0x128
0x1002d8114: mov      x24, x0
0x1002d8118: cbz      x0, #0x1002d81ec
0x1002d811c: mov      x0, x20
0x1002d8120: mov      x2, x24
0x1002d8124: bl       #0x100350e60  ; objc_msgSend$isEqualToData:  ; _certificatePublicKeyMatchesSystemPublicKey+0x13c
0x1002d8128: tbz      w0, #0, #0x1002d8218
0x1002d812c: mov      w25, #1
0x1002d8130: b        #0x1002d8270
0x1002d8134: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002d8138: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002d813c: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002d8140: stp      x24, x25, [sp]
0x1002d8144: adrp     x0, #0x1003b4000  ; page 0x1003b4000
0x1002d8148: add      x0, x0, #0x4db  ; c@"certificatePublicKeyMatchesSystemPublicKey"
0x1002d814c: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002d8150: add      x5, x5, #0x648  ; cf@"Failed to query systemKey (%d / %d) public key."
0x1002d8154: mov      w1, #0x106
0x1002d8158: b        #0x1002d81c0
0x1002d815c: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002d8160: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002d8164: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002d8168: adrp     x0, #0x1003b4000  ; page 0x1003b4000
0x1002d816c: add      x0, x0, #0x4db  ; c@"certificatePublicKeyMatchesSystemPublicKey"
0x1002d8170: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002d8174: add      x5, x5, #0x668  ; cf@"Failed to retrieve certificate public key."
0x1002d8178: mov      w1, #0x10f
0x1002d817c: mov      x3, #-1
0x1002d8180: mov      x4, #0
0x1002d8184: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _certificatePublicKeyMatchesSystemPublicKey+0x19c
0x1002d8188: mov      x29, x29
0x1002d818c: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _certificatePublicKeyMatchesSystemPublicKey+0x1a4
0x1002d8190: mov      x25, x0
0x1002d8194: mov      x0, x22
0x1002d8198: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _certificatePublicKeyMatchesSystemPublicKey+0x1b0
0x1002d819c: b        #0x1002d81e4
0x1002d81a0: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002d81a4: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002d81a8: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002d81ac: adrp     x0, #0x1003b4000  ; page 0x1003b4000
0x1002d81b0: add      x0, x0, #0x4db  ; c@"certificatePublicKeyMatchesSystemPublicKey"
0x1002d81b4: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002d81b8: add      x5, x5, #0x628  ; cf@"Failed to copy UIK."
0x1002d81bc: mov      w1, #0xfd
0x1002d81c0: mov      x3, #-1
0x1002d81c4: mov      x4, x22
0x1002d81c8: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _certificatePublicKeyMatchesSystemPublicKey+0x1e0
0x1002d81cc: mov      x29, x29
0x1002d81d0: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _certificatePublicKeyMatchesSystemPublicKey+0x1e8
0x1002d81d4: mov      x25, x0
0x1002d81d8: mov      x0, x22
0x1002d81dc: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _certificatePublicKeyMatchesSystemPublicKey+0x1f4
0x1002d81e0: mov      x23, #0
0x1002d81e4: mov      x24, #0
0x1002d81e8: b        #0x1002d8258
0x1002d81ec: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002d81f0: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002d81f4: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002d81f8: ldr      x4, [sp, #0x28]
0x1002d81fc: adrp     x0, #0x1003b4000  ; page 0x1003b4000