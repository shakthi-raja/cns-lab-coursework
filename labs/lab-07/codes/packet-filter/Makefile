#obj-m += seed_filter.o
#obj-m += seed_print.o
obj-m += seed_block.o
all:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) modules

clean:
	make -C /lib/modules/$(shell uname -r)/build M=$(PWD) clean

ins:
	sudo dmesg -C
	sudo insmod seed_filter.ko

rm:
	sudo rmmod seed_filter

