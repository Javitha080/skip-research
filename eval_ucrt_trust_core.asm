0x1002ed908: pacibsp  
0x1002ed90c: sub      sp, sp, #0x50
0x1002ed910: stp      x24, x23, [sp, #0x10]
0x1002ed914: stp      x22, x21, [sp, #0x20]
0x1002ed918: stp      x20, x19, [sp, #0x30]
0x1002ed91c: stp      x29, x30, [sp, #0x40]
0x1002ed920: add      x29, sp, #0x40
0x1002ed924: mov      x21, x2
0x1002ed928: mov      x20, x1
0x1002ed92c: bl       #0x10034f01c  ; __merge_dict_cb.cold.1+0xe5c  ; _evaluateUCRTTrust+0x24
0x1002ed930: mov      x19, x0
0x1002ed934: mov      x0, x20
0x1002ed938: bl       #0x10034f01c  ; __merge_dict_cb.cold.1+0xe5c  ; _evaluateUCRTTrust+0x30
0x1002ed93c: mov      x20, x0
0x1002ed940: cbz      x19, #0x1002ed9c4
0x1002ed944: mov      x0, x19
0x1002ed948: bl       #0x10034f02c  ; __merge_dict_cb.cold.1+0xe6c  ; _evaluateUCRTTrust+0x40
0x1002ed94c: bl       #0x10034fae0  ; objc_msgSend$bytes  ; _evaluateUCRTTrust+0x44
0x1002ed950: mov      x22, x0
0x1002ed954: mov      x0, x19
0x1002ed958: bl       #0x1003511c0  ; objc_msgSend$length  ; _evaluateUCRTTrust+0x50
0x1002ed95c: mov      x23, x0
0x1002ed960: mov      x0, x20
0x1002ed964: bl       #0x10034f02c  ; __merge_dict_cb.cold.1+0xe6c  ; _evaluateUCRTTrust+0x5c
0x1002ed968: bl       #0x10034fae0  ; objc_msgSend$bytes  ; _evaluateUCRTTrust+0x60
0x1002ed96c: mov      x24, x0
0x1002ed970: mov      x0, x20
0x1002ed974: bl       #0x1003511c0  ; objc_msgSend$length  ; _evaluateUCRTTrust+0x6c
0x1002ed978: mov      x3, x0
0x1002ed97c: mov      x0, x22
0x1002ed980: mov      x1, x23
0x1002ed984: mov      x2, x24
0x1002ed988: mov      x4, #0
0x1002ed98c: mov      x5, #0
0x1002ed990: bl       #0x10034710c  ; _CTEvaluateUcrtTestRoot+0x0  ; _evaluateUCRTTrust+0x88
0x1002ed994: cbz      w0, #0x1002eda14
0x1002ed998: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002ed99c: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002ed9a0: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002ed9a4: str      x0, [sp]
0x1002ed9a8: adrp     x0, #0x1003b7000  ; page 0x1003b7000
0x1002ed9ac: add      x0, x0, #0x5e4  ; c@"evaluateUCRTTrust"
0x1002ed9b0: adrp     x5, #0x1003ef000  ; page 0x1003ef000
0x1002ed9b4: add      x5, x5, #0x108  ; cf@"Failed to evaluate trust: 0x%08x"
0x1002ed9b8: mov      w1, #0x99
0x1002ed9bc: mov      x3, #-1
0x1002ed9c0: b        #0x1002ed9e8
0x1002ed9c4: adrp     x8, #0x1003d1000  ; page 0x1003d1000
0x1002ed9c8: add      x8, x8, #0x120  ; _MobileActivationErrorDomain+0x0
0x1002ed9cc: ldr      x2, [x8]  ; -> cf@"com.apple.MobileActivation.ErrorDomain"
0x1002ed9d0: adrp     x0, #0x1003b7000  ; page 0x1003b7000
0x1002ed9d4: add      x0, x0, #0x5e4  ; c@"evaluateUCRTTrust"
0x1002ed9d8: adrp     x5, #0x1003ec000  ; page 0x1003ec000
0x1002ed9dc: add      x5, x5, #0x608  ; cf@"Invalid input."
0x1002ed9e0: mov      w1, #0x93
0x1002ed9e4: mov      x3, #-2
0x1002ed9e8: mov      x4, #0
0x1002ed9ec: bl       #0x100321bf8  ; _createMobileActivationError+0x0  ; _evaluateUCRTTrust+0xe4
0x1002ed9f0: mov      x29, x29
0x1002ed9f4: bl       #0x10034f04c  ; __merge_dict_cb.cold.1+0xe8c  ; _evaluateUCRTTrust+0xec
0x1002ed9f8: cbz      x21, #0x1002eda0c
0x1002ed9fc: bl       #0x10034f02c  ; __merge_dict_cb.cold.1+0xe6c  ; _evaluateUCRTTrust+0xf4
0x1002eda00: mov      w22, #0
0x1002eda04: str      x0, [x21]
0x1002eda08: b        #0x1002eda1c
0x1002eda0c: mov      w22, #0
0x1002eda10: b        #0x1002eda1c
0x1002eda14: mov      x0, #0
0x1002eda18: mov      w22, #1
0x1002eda1c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _evaluateUCRTTrust+0x114
0x1002eda20: mov      x0, x20
0x1002eda24: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _evaluateUCRTTrust+0x11c
0x1002eda28: mov      x0, x19
0x1002eda2c: bl       #0x10034f00c  ; __merge_dict_cb.cold.1+0xe4c  ; _evaluateUCRTTrust+0x124
0x1002eda30: mov      x0, x22
0x1002eda34: ldp      x29, x30, [sp, #0x40]
0x1002eda38: ldp      x20, x19, [sp, #0x30]
0x1002eda3c: ldp      x22, x21, [sp, #0x20]
0x1002eda40: ldp      x24, x23, [sp, #0x10]
0x1002eda44: add      sp, sp, #0x50
0x1002eda48: retab    