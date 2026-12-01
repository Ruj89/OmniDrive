; Historical offline diagnostic. The normal JB7 build keeps all 96 bytes.
.arm.little
.thumb
.if filesize(InputImage) != 0x200000
    .error "Expected a complete 2 MiB JB7 image"
.endif
.if readu32(InputImage, 0x9FC50) != 0xD9012960 || readu16(InputImage, 0x9FC54) != 0x2160
    .error "Unexpected JB7 INQUIRY limit instructions"
.endif
.open InputImage, OutputImage, 0
.org 0x9FC50
    cmp r1, #94
.org 0x9FC54
    mov r1, #94
.close
