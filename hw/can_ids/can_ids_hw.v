// CAN-IDS 하드웨어 규칙 (프레임당 1사이클). 시뮬레이션 · 합성 가능성까지만 주장한다 - 실제 FPGA 합성 결과 · 타이밍은 보증하지 않는다.
// Python 기준: fieldbus/hw_ref.py RuleModel. 같은 벡터(vectors.json)로 비교한다.
// 규칙 3개: unknown(허용 목록에 없는 ID) · period_fast(기대 주기의 절반보다 빨리 온 프레임) · flood(1000ms 고정 창에서 100 프레임 초과).
// 하지 않는 것: 침묵(주기 프레임이 안 옴) 검사 - 별도 타이머가 필요하다. MAC · 카운터 검사 - HMAC 하드웨어가 없다. 소프트웨어 CAN-IDS 가 맡는다.
// 출력은 레지스터다: valid 로 프레임을 넣은 클록 다음부터 그 프레임의 판정이 보인다 (valid 가 없던 클록에는 0).
module can_ids_hw (
    input  wire        clk,
    input  wire        rst,
    input  wire        valid,
    input  wire [10:0] can_id,
    input  wire [15:0] t_ms,
    output reg         unknown,
    output reg         period_fast,
    output reg         flood
);
    localparam [10:0] ID_LEVEL = 11'h100, ID_POWER = 11'h110, ID_CMD = 11'h200, ID_ACT = 11'h201;
    localparam [15:0] HALF_LEVEL = 16'd50, HALF_POWER = 16'd100, HALF_ACT = 16'd250;   // 기대 주기 100 · 200 · 500 ms 의 절반
    localparam [15:0] WINDOW_MS = 16'd1000;
    localparam [7:0]  FLOOD_MAX = 8'd100;

    reg        seen_l, seen_p, seen_a;
    reg [15:0] last_l, last_p, last_a;
    reg        started;
    reg [15:0] win_start;
    reg [7:0]  count;

    wire is_l = (can_id == ID_LEVEL);
    wire is_p = (can_id == ID_POWER);
    wire is_c = (can_id == ID_CMD);
    wire is_a = (can_id == ID_ACT);
    wire known = is_l | is_p | is_c | is_a;

    wire [15:0] gap_l = t_ms - last_l;
    wire [15:0] gap_p = t_ms - last_p;
    wire [15:0] gap_a = t_ms - last_a;
    wire        fast = (is_l & seen_l & (gap_l < HALF_LEVEL)) |
                       (is_p & seen_p & (gap_p < HALF_POWER)) |
                       (is_a & seen_a & (gap_a < HALF_ACT));

    wire [15:0] win_age   = t_ms - win_start;
    wire        new_win   = ~started | (win_age >= WINDOW_MS);
    wire [7:0]  count_next = new_win ? 8'd1 : ((count == 8'd255) ? 8'd255 : count + 8'd1);

    always @(posedge clk) begin
        if (rst) begin
            unknown <= 1'b0; period_fast <= 1'b0; flood <= 1'b0;
            seen_l <= 1'b0; seen_p <= 1'b0; seen_a <= 1'b0;
            last_l <= 16'd0; last_p <= 16'd0; last_a <= 16'd0;
            started <= 1'b0; win_start <= 16'd0; count <= 8'd0;
        end else begin
            unknown <= 1'b0; period_fast <= 1'b0; flood <= 1'b0;
            if (valid) begin
                unknown     <= ~known;
                period_fast <= fast;
                flood       <= (count_next > FLOOD_MAX);
                started     <= 1'b1;
                if (new_win) win_start <= t_ms;
                count <= count_next;
                if (is_l) begin seen_l <= 1'b1; last_l <= t_ms; end
                if (is_p) begin seen_p <= 1'b1; last_p <= t_ms; end
                if (is_a) begin seen_a <= 1'b1; last_a <= t_ms; end
            end
        end
    end
endmodule
