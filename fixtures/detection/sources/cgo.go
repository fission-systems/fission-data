package main

/*
#include <stdio.h>
#include <stdlib.h>
static void say(const char *text) { puts(text); }
*/
import "C"

import (
	"os"
	"unsafe"
)

func main() {
	text := C.CString(os.Args[0])
	defer C.free(unsafe.Pointer(text))
	C.say(text)
}
