idf_component_register(SRCS "main.c" "hs_out.c" "hs_policy.c" "hs_ble.c" "hs_led.c"
                       INCLUDE_DIRS "."
                       PRIV_REQUIRES nvs_flash bt esp_timer vfs
                                     esp_driver_uart esp_driver_usb_serial_jtag
                                     esp_driver_rmt)

# L2CAP「连接参数更新响应」由 NimBLE 内部直接拼包发出，应用回调只能选
# 接受/拒绝。要模拟「不回应」「口头接受但不改参数」，在链接期把
# ble_l2cap_sig_tx 包一层（hs_ble.c 的 __wrap_ble_l2cap_sig_tx）。
# 调用方 ble_l2cap_sig.c 与定义方 ble_l2cap_sig_cmd.c 不在同一编译单元，
# --wrap 才生效；已在 ESP-IDF v6.1.1 上核对过这个结构。
target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=ble_l2cap_sig_tx")
