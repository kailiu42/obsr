.PHONY: all one two
all: one two

one two:
	./probe race $@
