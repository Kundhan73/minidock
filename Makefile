CC      ?= gcc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=gnu11 -Wall -Wextra -Wshadow -Wformat=2 -Werror
SRC     := $(wildcard src/*.c)
OBJ     := $(SRC:src/%.c=build/%.o)
DOCKER  := docker run --rm --privileged --cgroupns=private --tmpfs /var/lib/minidock \
           -v "$(CURDIR)":/src

build/minidock: $(OBJ)
	$(CC) $(CFLAGS) $^ -o $@

build/%.o: src/%.c src/minidock.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build:
	mkdir -p $@

test: build/minidock          ## run the tests (root, Linux)
	tests/run.sh
bench: build/minidock         ## run the benchmarks (root, Linux)
	python3 tests/bench.py
clean:
	rm -rf build

# The same from any machine with Docker, including macOS.
docker-image:
	docker build -t minidock-dev .
docker-test: docker-image
	$(DOCKER) minidock-dev make clean test
docker-bench: docker-image
	$(DOCKER) minidock-dev make clean bench
docker-shell: docker-image
	$(DOCKER) -it minidock-dev bash -c 'make && bash'

.PHONY: test bench clean docker-image docker-test docker-bench docker-shell
