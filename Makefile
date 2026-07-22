CC      ?= cc
CFLAGS  ?= -O2 -Wall -Wextra
OBJS     = main.o decompress.o compress.o integrity.o

elektron-firmware-tool: $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS)

%.o: %.c format.h
	$(CC) $(CFLAGS) -c -o $@ $<

clean:
	rm -f elektron-firmware-tool $(OBJS)

.PHONY: clean
