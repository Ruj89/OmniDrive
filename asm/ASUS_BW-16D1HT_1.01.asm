; JB7 INQUIRY-94 experiment. InputImage and OutputImage are supplied by the
; offline builder, which verifies the input hash and finalizes the CMACs.
.arm.little
.thumb
.if filesize(InputImage) != 0x200000
    .error "Expected a complete 2 MiB JB7 image"
.endif
.if readu32(InputImage, 0x9FC50) != 0xD9012960
    .error "Unexpected JB7 INQUIRY limit comparison"
.endif
.if readu16(InputImage, 0x9FC54) != 0x2160
    .error "Unexpected JB7 INQUIRY limit assignment"
.endif
.open InputImage, OutputImage, 0
.org 0x9FC50
.area 2
    cmp r1, #94
.endarea
.org 0x9FC54
.area 2
    mov r1, #94
.endarea
.close
