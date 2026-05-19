CC = gcc
CFLAGS = -std=c11 -Wall -Wextra -Werror -O2
DBGFLAGS = -std=c11 -Wall -Wextra -g -fsanitize=address
LDFLAGS =

SRC = src/main.c src/editor.c src/rle.c src/crypto.c src/storage.c
BIN = editor_r3

all: $(BIN)

$(BIN): $(SRC)
	$(CC) $(CFLAGS) $(SRC) -o $(BIN) $(LDFLAGS)

debug:
	$(CC) $(DBGFLAGS) $(SRC) -o $(BIN)_debug $(LDFLAGS)

run: $(BIN)
	./$(BIN)

valgrind: $(BIN)
	valgrind --leak-check=full --show-leak-kinds=all ./$(BIN)

clean:
	rm -f $(BIN) $(BIN)_debug benchmark_plano.txt benchmark_comprimido.r3c *.r3c

.PHONY: all debug run valgrind clean
