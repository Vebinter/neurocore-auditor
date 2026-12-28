// NeuroCore Top Module (заготовка)
// Это учебный пример, не production-ready код

module neurocore_top (
    input  wire        clk,
    input  wire        rst_n,
    input  wire [31:0] data_in,
    output wire [31:0] data_out,
    output wire        valid_out
);

    // Регистр для хранения данных
    reg [31:0] data_reg;
    reg        valid_reg;

    // Простая логика (заготовка для будущей матричной операции)
    always @(posedge clk or negedge rst_n) begin
        if (!rst_n) begin
            data_reg  <= 32'b0;
            valid_reg <= 1'b0;
        end else begin
            data_reg  <= data_in;  // В будущем: matrix multiplication
            valid_reg <= 1'b1;
        end
    end

    assign data_out  = data_reg;
    assign valid_out = valid_reg;

endmodule
