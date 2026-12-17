(* 배수지 수위 제어 - IEC 61131-3 구조화 텍스트(ST). OpenPLC v3 런타임에서 100 ms 주기로 돈다.
   판단 규칙은 펌웨어 firmware/rtu_py/logic.py 의 Process.step 중 제어 · 인터록 · 경보 부분을 옮긴 것이다
   (중앙값 필터 · 펌프 가드 · 사건 보고 · LCD 는 옮기지 않았다 - 문서 참고).

   현장 입출력은 원격 I/O(testbed/plc/iosim.py)에 있고, OpenPLC 가 Modbus 마스터로 폴링한다 (mbconfig.cfg).
     %IW100 수위 cm · %IW101 모터 온도 x10 · %IW102 유입 유량 x10 · %IW103 유출 유량 x10   (원격 I/O 입력 레지스터 0~3)
     %QX100.0 밸브 · %QX100.1 펌프                                                              (원격 I/O 코일 0~1)

   SCADA 쪽 Modbus 서버(502)의 지도는 RTU 에뮬레이터와 같다 - 화면 · 공격 도구를 그대로 쓴다.
     입력 레지스터 %IW0 수위 · %IW1 모터 x10 · %IW2 상태 비트(1 수동 · 2 인터록 · 4 센서 의심 · 32 HH 경보 · 64 LL 경보) · %IW3 유입 · %IW4 유출
     코일 %QX0.0 밸브 · %QX0.1 펌프 · %QX0.2 수동 모드 · %QX0.3 센서 의심 확인(1 을 쓰면 래치 해제 후 0 으로 돌아감)
     홀딩 레지스터 %QW0 수위 상한 · %QW1 수위 하한 (범위 20~195, 하한 < 상한 이 아니면 되돌린다)
   의도적 취약점: Modbus 에 인증이 없다. 그러나 인터록(모터 과열 · 넘침 HH · 센서 의심)은 프로그램 안에 있어 Modbus 로 끌 수 없다. *)
PROGRAM reservoir
  VAR
    io_level AT %IW100 : INT;
    io_motor AT %IW101 : INT;
    io_qin AT %IW102 : INT;
    io_qout AT %IW103 : INT;
    io_valve AT %QX100.0 : BOOL;
    io_pump AT %QX100.1 : BOOL;

    mb_level AT %IW0 : INT;
    mb_motor AT %IW1 : INT;
    mb_status AT %IW2 : INT;
    mb_qin AT %IW3 : INT;
    mb_qout AT %IW4 : INT;
    mb_valve AT %QX0.0 : BOOL;
    mb_pump AT %QX0.1 : BOOL;
    mb_manual AT %QX0.2 : BOOL;
    mb_ack AT %QX0.3 : BOOL;
    sp_high AT %QW0 : INT;
    sp_low AT %QW1 : INT;
  END_VAR
  VAR
    valve_open : BOOL := FALSE;
    pump_on : BOOL := TRUE;
    interlock : BOOL := FALSE;
    suspect : BOOL := FALSE;
    hh_active : BOOL := FALSE;
    ll_active : BOOL := FALSE;
    hh_n : INT := 0;
    ll_n : INT := 0;
    last_level : INT := -1;
    started : BOOL := FALSE;
    scan_n : INT := 0;
    good_high : INT := 170;
    good_low : INT := 50;
    pump_out : BOOL;
    status : INT;
  END_VAR
  VAR CONSTANT
    TANK_CM : INT := 200;
    LEVEL_HH : INT := 190;
    LEVEL_LL : INT := 20;
    ALARM_DEADBAND : INT := 5;
    ALARM_CONFIRM_N : INT := 3;
    JUMP_LATCH_CM : INT := 100;
    MOTOR_HOT_X10 : INT := 700;
    MOTOR_RESET_X10 : INT := 600;
    MOTOR_MIN_X10 : INT := -300;
    MOTOR_MAX_X10 : INT := 1500;
    SP_MIN : INT := 20;
    SP_MAX : INT := 195;
    WARMUP_SCANS : INT := 20;
  END_VAR

  (* 첫 주기: 설정값 레지스터는 0 으로 시작하므로 기본값을 넣는다 *)
  IF NOT started THEN
    sp_high := good_high;
    sp_low := good_low;
    started := TRUE;
  END_IF;

  (* 설정값 검증 - 범위 밖이거나 하한 >= 상한이면 마지막 정상값으로 되돌린다 *)
  IF sp_high < SP_MIN OR sp_high > SP_MAX OR sp_low < SP_MIN OR sp_low > SP_MAX OR sp_low >= sp_high THEN
    sp_high := good_high;
    sp_low := good_low;
  ELSE
    good_high := sp_high;
    good_low := sp_low;
  END_IF;

  (* 센서 위조 · 고장: 한 주기에 JUMP_LATCH_CM 이상 바뀌거나 모터 온도가 범위 밖이면 래치. 확인 코일로만 풀린다 *)
  (* 시작 직후 원격 I/O 첫 폴링 전에는 입력이 0 이다 - 2초(20 주기) 동안은 급변 판정을 하지 않는다 *)
  IF scan_n < WARMUP_SCANS THEN
    scan_n := scan_n + 1;
    last_level := -1;
  END_IF;
  IF last_level >= 0 AND ABS(io_level - last_level) >= JUMP_LATCH_CM THEN
    suspect := TRUE;
  END_IF;
  IF io_motor < MOTOR_MIN_X10 OR io_motor > MOTOR_MAX_X10 THEN
    suspect := TRUE;
  END_IF;
  IF mb_ack THEN
    suspect := FALSE;
    mb_ack := FALSE;
  END_IF;
  IF scan_n >= WARMUP_SCANS THEN
    last_level := io_level;
  END_IF;

  (* 인터록: 모터 과열이면 펌프 강제 정지, 식어야 풀린다 (히스테리시스) *)
  IF NOT interlock AND io_motor >= MOTOR_HOT_X10 THEN
    interlock := TRUE;
  ELSIF interlock AND io_motor <= MOTOR_RESET_X10 THEN
    interlock := FALSE;
  END_IF;

  IF mb_manual THEN
    (* 수동 모드: 코일이 명령이다 *)
    valve_open := mb_valve;
    pump_on := mb_pump;
  ELSE
    (* 자동: 히스테리시스 제어 *)
    IF io_level >= sp_high THEN
      valve_open := TRUE;
      pump_on := FALSE;
    ELSIF io_level <= sp_low THEN
      valve_open := FALSE;
      pump_on := TRUE;
    END_IF;
    mb_valve := valve_open;
    mb_pump := pump_on;
  END_IF;

  (* 강제 정지는 수동 모드보다 우선한다 - Modbus 로 끌 수 없는 부분 *)
  pump_out := pump_on AND NOT interlock AND NOT suspect AND io_level < LEVEL_HH;
  io_valve := valve_open;
  io_pump := pump_out;

  (* 경보: 연속 ALARM_CONFIRM_N 주기 넘으면 켜고, 데드밴드만큼 돌아와야 끈다 *)
  IF io_level >= LEVEL_HH THEN hh_n := hh_n + 1; ELSE hh_n := 0; END_IF;
  IF io_level <= LEVEL_LL THEN ll_n := ll_n + 1; ELSE ll_n := 0; END_IF;
  IF hh_n >= ALARM_CONFIRM_N THEN
    hh_active := TRUE;
  ELSIF hh_active AND io_level < LEVEL_HH - ALARM_DEADBAND THEN
    hh_active := FALSE;
  END_IF;
  IF ll_n >= ALARM_CONFIRM_N THEN
    ll_active := TRUE;
  ELSIF ll_active AND io_level > LEVEL_LL + ALARM_DEADBAND THEN
    ll_active := FALSE;
  END_IF;

  status := 0;
  IF mb_manual THEN status := status + 1; END_IF;
  IF interlock THEN status := status + 2; END_IF;
  IF suspect THEN status := status + 4; END_IF;
  IF hh_active THEN status := status + 32; END_IF;
  IF ll_active THEN status := status + 64; END_IF;

  mb_level := io_level;
  mb_motor := io_motor;
  mb_status := status;
  mb_qin := io_qin;
  mb_qout := io_qout;
END_PROGRAM

CONFIGURATION Config0
  RESOURCE Res0 ON PLC
    TASK task0(INTERVAL := T#100ms, PRIORITY := 0);
    PROGRAM instance0 WITH task0 : reservoir;
  END_RESOURCE
END_CONFIGURATION
