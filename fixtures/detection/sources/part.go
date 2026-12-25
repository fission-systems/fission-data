// Linked into a C program as a static library.
package main

import "C"

//export part
func part(value C.int) C.int {
	total := C.int(0)
	for index := C.int(0); index <= value; index++ {
		total += index * index
	}
	return total
}

func main() {}
