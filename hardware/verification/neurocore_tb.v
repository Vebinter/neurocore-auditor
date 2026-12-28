`timescale 1ns/1ps

module neurocore_tb;

    reg        clk;
    reg        rst_n;
    reg  [31:0] data_in;
    wire [31:0] data_out;
    wire       valid_out;

    // DUT (Device Under Test)
    neurocore_top dut (
        .clk(clk),
        .rst_n(rst_n),
        .data_in(data_in),
        .data_out(data_out),
        .valid_out(valid_out)
    );

    // Clock generation
    initial begin
        clk = 0;
        forever #5 clk = ~clk;  // 100 MHz
    end

    // Test sequence
    initial begin
        // Reset
        rst_n = 0;
        data_in = 32'h0;
        #20;
        rst_n = 1;

        // Test 1
        data_in = 32'hDEADBEEF;
        #10;
        $display("Test 1: in=%h, out=%h", data_in, data_out);

        // Test 2
        data_in = 32'hCAFEBABE;
        #10;
        $display("Test 2: in=%h, out=%h", data_in, data_out);

        #20;
        $finish;
    end

endmodule
