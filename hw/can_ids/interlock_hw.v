// 하드웨어 인터락 (S4). 안전 로직(fieldbus/safety.py)의 래치 조건을 조합 논리 + 래치 레지스터로 옮긴 것이다.
// valve_en/pump_en = 명령 유효 AND 위험 없음 AND 래치 없음. 위험은 클록을 기다리지 않고 조합 경로로 즉시 펌프를 끈다.
// 한계: **입력(수위 · 압력 · 전류)이 위조되면 인터락도 속는다** - 입력의 신뢰도까지만 안전하다. 값은 x100 정수(수위 m, 압력 bar, 전류 A).
// 이 모듈은 와치독 · 신선도 · 변화율 검사를 하지 않는다 (소프트웨어 안전 로직의 일). cmd_ok 는 소프트웨어(와치독)가 준다.
module interlock_hw (
    input  wire        clk,
    input  wire        rst,
    input  wire        cmd_ok,
    input  wire        estop,
    input  wire        reset_btn,
    input  wire [15:0] level_x100,
    input  wire [15:0] pressure_x100,
    input  wire [15:0] amps_x100,
    output wire        pump_en,
    output wire        valve_en,
    output reg         trip_level,
    output reg         trip_press,
    output reg         trip_curr,
    output reg         trip_estop
);
    localparam [15:0] LEVEL_HH = 16'd480, PRESS_MAX = 16'd600, AMPS_MAX = 16'd1430;   // 4.80 m · 6.00 bar · 14.30 A (safety.Limits 와 같은 값)

    wire h_level = (level_x100 >= LEVEL_HH);
    wire h_press = (pressure_x100 > PRESS_MAX);
    wire h_curr  = (amps_x100 > AMPS_MAX);
    wire hazard  = h_level | h_press | h_curr;
    wire clear   = reset_btn & ~hazard & ~estop;       // 위험이 남아 있거나 비상정지가 눌려 있으면 리셋 불가

    always @(posedge clk) begin
        if (rst | clear) begin
            trip_level <= 1'b0; trip_press <= 1'b0; trip_curr <= 1'b0; trip_estop <= 1'b0;
        end else begin
            trip_level <= trip_level | h_level;
            trip_press <= trip_press | h_press;
            trip_curr  <= trip_curr  | h_curr;
            trip_estop <= trip_estop | estop;
        end
    end

    wire any_trip = trip_level | trip_press | trip_curr | trip_estop;
    assign pump_en  = cmd_ok & ~hazard & ~estop & ~any_trip;
    assign valve_en = ~(estop | trip_estop);
endmodule
