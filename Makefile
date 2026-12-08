CC = gcc
CXX = g++
CFLAGS = -std=c11 -O2 -Wall -Wextra -Werror
CXXFLAGS = -std=c++17 -O2 -Wall -Wextra -Werror
LDFLAGS = -static -static-libgcc -static-libstdc++ -lws2_32 -lshell32 -lpthread

C_SRCS = core_c/checksum.c core_c/packet_codec.c core_c/pcap_io.c core_c/npcap_capture.c
CPP_SRCS = engine_cpp/packet_bridge.cpp engine_cpp/simulator.cpp engine_cpp/http_server.cpp engine_cpp/main.cpp

C_OBJS = build/checksum.o build/packet_codec.o build/pcap_io.o build/npcap_capture.o
CPP_OBJS = build/packet_bridge.o build/simulator.o build/http_server.o build/main.o

TARGET = netpulse.exe

all: $(TARGET)

build:
	@if not exist build mkdir build

build/checksum.o: core_c/checksum.c core_c/netpulse_c.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/packet_codec.o: core_c/packet_codec.c core_c/netpulse_c.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/pcap_io.o: core_c/pcap_io.c core_c/netpulse_c.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/npcap_capture.o: core_c/npcap_capture.c core_c/netpulse_c.h | build
	$(CC) $(CFLAGS) -c $< -o $@

build/packet_bridge.o: engine_cpp/packet_bridge.cpp engine_cpp/packet_bridge.hpp engine_cpp/json_util.hpp core_c/netpulse_c.h | build
	$(CXX) $(CXXFLAGS) -c $< -o $@

build/simulator.o: engine_cpp/simulator.cpp engine_cpp/simulator.hpp engine_cpp/packet_bridge.hpp engine_cpp/json_util.hpp core_c/netpulse_c.h | build
	$(CXX) $(CXXFLAGS) -c $< -o $@

build/http_server.o: engine_cpp/http_server.cpp engine_cpp/http_server.hpp engine_cpp/simulator.hpp engine_cpp/json_util.hpp core_c/netpulse_c.h | build
	$(CXX) $(CXXFLAGS) -c $< -o $@

build/main.o: engine_cpp/main.cpp engine_cpp/http_server.hpp engine_cpp/simulator.hpp engine_cpp/packet_bridge.hpp core_c/netpulse_c.h | build
	$(CXX) $(CXXFLAGS) -c $< -o $@

$(TARGET): $(C_OBJS) $(CPP_OBJS)
	$(CXX) $(C_OBJS) $(CPP_OBJS) -o $(TARGET) $(LDFLAGS)

test: $(TARGET)
	.\$(TARGET) --self-test

clean:
	@if exist build rmdir /s /q build
	@if exist $(TARGET) del $(TARGET)
