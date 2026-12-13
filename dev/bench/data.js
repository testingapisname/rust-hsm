window.BENCHMARK_DATA = {
  "lastUpdate": 1797127928509,
  "repoUrl": "https://github.com/testingapisname/rust-hsm",
  "entries": {
    "HSM Performance Benchmarks": [
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "d272765e7e21c382017dcdab81193df01fca2b0a",
          "message": "Fix YAML indentation error in benchmark workflow\n\n- Fix incorrect indentation of Store benchmark result step\n- YAML syntax is now correct",
          "timestamp": "2025-12-29T12:59:16-06:00",
          "tree_id": "dbb1eea1f97c8c41a57c63c73bbc200e80d80741",
          "url": "https://github.com/testingapisname/rust-hsm/commit/d272765e7e21c382017dcdab81193df01fca2b0a"
        },
        "date": 1767034898695,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 908.7652737088317,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 176.17432085424727,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11895.126852011776,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1027.4464017686544,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18171.37129526625,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8674.489436900723,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18524.412025900092,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28543.537457684204,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 344243.5592030073,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 292698.9181847984,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 295347.6832927723,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 32046.228607540095,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32783.015775187196,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 641362.7676086148,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27796.77223880763,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 407156.17696636077,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23917.780238651612,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115593.03852484789,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4722.045748879152,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9496.585977341145,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 373.73555730706306,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1355.0789170859732,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "fca99e4450d1ef5c41aaa2c883c4da425dbf7a2d",
          "message": "Simplify benchmark GitHub Pages path\n\n- Remove custom benchmark-data-dir-path to use default root path\n- Update benchmark results URL to point to root GitHub Pages",
          "timestamp": "2025-12-29T13:06:41-06:00",
          "tree_id": "89dcc25286748a79466ad1e194aab384facbda70",
          "url": "https://github.com/testingapisname/rust-hsm/commit/fca99e4450d1ef5c41aaa2c883c4da425dbf7a2d"
        },
        "date": 1767035339115,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 915.6773596904835,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 176.13717134538777,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11781.12738791671,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1028.3646414834975,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18029.17986703119,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8594.66707783554,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18425.286568482,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28611.66474682396,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 406705.7646475081,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 293913.63641707523,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 292981.9112967965,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31698.89599085043,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 33363.69429514191,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 642549.6369594551,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28471.615223203225,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 406639.61157784297,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23630.315994037595,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 108710.30443233653,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4844.680042311497,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9537.201571425629,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 390.72763010665483,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1353.000659154861,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "fa6a43c66e63a7e28f5f055fedda96743035ec77",
          "message": "refactor: Transform CLI to modular architecture\n\n- Refactor 842-line main.rs into clean 35-line entry point\n- Organize commands into focused modules by category:\n  * info.rs - Information and listing commands\n  * token.rs - Token management operations\n  * keys.rs - Key management operations\n  * crypto.rs - Sign/verify/encrypt/decrypt operations\n  * symmetric.rs - Symmetric key operations\n  * key_wrap.rs - Key wrapping/unwrapping\n  * mac.rs - HMAC and CMAC operations\n  * util.rs - Utility commands (benchmark, audit, troubleshooting)\n  * analyze.rs - Observability log analysis\n- Add commands/common.rs for shared utilities (PIN handling, config)\n- Implement commands/mod.rs as main dispatcher with routing logic\n- All 55 integration tests pass - no functionality lost\n- Update documentation with CLI_ARCHITECTURE.md\n- Improve maintainability, testability, and extensibility\n\nBreaking: None (full backward compatibility maintained)\nFeatures: Modular command architecture for easier maintenance",
          "timestamp": "2025-12-29T13:23:57-06:00",
          "tree_id": "507089a77ed7f005ba4122a5bb4426b9a8ace86f",
          "url": "https://github.com/testingapisname/rust-hsm/commit/fa6a43c66e63a7e28f5f055fedda96743035ec77"
        },
        "date": 1767036390850,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 901.2430322422758,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.94920726436567,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11584.379344866278,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1028.0935824239589,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18022.655198490713,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8129.163961009928,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18509.880574250536,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27601.83143671949,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 410047.8115748296,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 293829.0032732551,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 294053.6471473856,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31687.12387383962,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32877.60587904197,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 643045.4633142563,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28244.486535005937,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 410890.23478268017,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23168.32389687501,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 116165.06591205839,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4712.1001076243665,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9545.274573641222,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 380.97369516071285,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1326.8648847118945,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "fa6a43c66e63a7e28f5f055fedda96743035ec77",
          "message": "refactor: Transform CLI to modular architecture\n\n- Refactor 842-line main.rs into clean 35-line entry point\n- Organize commands into focused modules by category:\n  * info.rs - Information and listing commands\n  * token.rs - Token management operations\n  * keys.rs - Key management operations\n  * crypto.rs - Sign/verify/encrypt/decrypt operations\n  * symmetric.rs - Symmetric key operations\n  * key_wrap.rs - Key wrapping/unwrapping\n  * mac.rs - HMAC and CMAC operations\n  * util.rs - Utility commands (benchmark, audit, troubleshooting)\n  * analyze.rs - Observability log analysis\n- Add commands/common.rs for shared utilities (PIN handling, config)\n- Implement commands/mod.rs as main dispatcher with routing logic\n- All 55 integration tests pass - no functionality lost\n- Update documentation with CLI_ARCHITECTURE.md\n- Improve maintainability, testability, and extensibility\n\nBreaking: None (full backward compatibility maintained)\nFeatures: Modular command architecture for easier maintenance",
          "timestamp": "2025-12-29T19:23:57Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/fa6a43c66e63a7e28f5f055fedda96743035ec77"
        },
        "date": 1767036914680,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 917.5213454459607,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.94264314874667,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12008.480869529298,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1026.480971331844,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18284.009171259,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8660.265575704145,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18395.953773175683,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28224.987016505973,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 406180.4415993761,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 298380.9847766021,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 269012.4552766793,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 32117.741069340915,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 33447.567926993324,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 567124.9035887663,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28560.787637977166,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 409711.80871375074,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23708.963932501527,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115298.76215248954,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4868.474746783326,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9670.987212440448,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 389.92856625644754,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1356.24666871912,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "2779bf3f6ab6c4ea8a58b12f8a0e5b4993229cce",
          "message": "Implement comprehensive PKCS#11 observability system\n\n- Add rust-hsm-analyze crate for parsing pkcs11-spy logs into structured JSON\n- Implement enhanced template parser with rich contextual data capture\n- Add analyze command to CLI with multiple output formats (text, JSON, events, pretty-events)\n- Add comprehensive observability documentation with real-world examples\n- Support complete session analysis with timing statistics and operation flow\n- Create 'Wireshark for PKCS#11' experience with detailed HSM operation visibility\n- Include performance monitoring, security auditing, and debugging capabilities\n- Add integration examples for Prometheus, ELK stack, and Grafana dashboards\n- Format code with cargo fmt for consistency",
          "timestamp": "2025-12-29T22:04:02-06:00",
          "tree_id": "0e33be77ea48098dc123f9c45d95e3ff8dda3fea",
          "url": "https://github.com/testingapisname/rust-hsm/commit/2779bf3f6ab6c4ea8a58b12f8a0e5b4993229cce"
        },
        "date": 1767067582581,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1440.52955249258,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 191.06364239363967,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15991.801962641872,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1079.3684908548237,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 24138.834992234537,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10044.864382277001,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24716.403980725157,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 45745.361191648364,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 465974.53915118077,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 311392.61003057874,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 309632.0332916362,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 53228.97615128953,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 49548.80854934962,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 857427.0329594952,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44537.59730351571,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 460710.6000294855,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 30789.883675819474,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 77476.2574009195,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6800.063050184601,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 11738.23822660575,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 591.4295074756039,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1089.2774879065146,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "7fd8aacb7998f4f28423040374fbe3d248bb6bf9",
          "message": "feat: Add Interactive TUI mode with scrollable command output\n\n- Implement complete TUI framework using ratatui 0.28 + crossterm 0.28\n- Add Interactive command to CLI with 6 menu categories\n- Implement real PKCS#11 command execution for info and list-slots\n- Add comprehensive scrolling system with PageUp/PageDown support\n- Fix scrolling logic consistency between render and scroll methods\n- Disable tracing for interactive mode to prevent TUI corruption\n- Add demo script and comprehensive documentation\n- Support both SoftHSM2 and Kryoptic HSM providers\n\nTUI Features:\n- Menu-driven interface with hierarchical navigation\n- Real-time status feedback with emojis and progress indicators\n- Scrollable command output for large results (tested with 146+ lines)\n- Graceful error handling and recovery\n- Clean terminal management and proper cleanup\n\nArchitecture:\n- crates/rust-hsm-cli/src/commands/interactive.rs (765 lines)\n- Modular command execution with real PKCS#11 integration\n- Consistent error handling and status management\n- Memory-safe PKCS#11 lifecycle (initialize/finalize)\n\nTested extensively in Docker with multiple HSM providers and various\noutput sizes. Foundation ready for expanding to full PKCS#11 functionality.",
          "timestamp": "2025-12-30T11:12:52-06:00",
          "tree_id": "a0239c0527a426c8e6d44de40a53bd2ebfa01c30",
          "url": "https://github.com/testingapisname/rust-hsm/commit/7fd8aacb7998f4f28423040374fbe3d248bb6bf9"
        },
        "date": 1767114961800,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 913.4995409208058,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.98600868994274,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11811.574208813512,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1018.6392442462825,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18176.0415053543,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8640.577881848738,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18676.040544936983,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28586.146353065207,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 405087.9040751843,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 292401.08071439434,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 289685.45952804445,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31821.453642188117,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32640.633802770928,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 640976.3351537061,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27979.400446215477,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 403645.72821725823,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23221.34915109714,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 112364.85317284636,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4687.092955271166,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9469.453059542406,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 382.5493386314887,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1330.2205463098724,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "7fd8aacb7998f4f28423040374fbe3d248bb6bf9",
          "message": "feat: Add Interactive TUI mode with scrollable command output\n\n- Implement complete TUI framework using ratatui 0.28 + crossterm 0.28\n- Add Interactive command to CLI with 6 menu categories\n- Implement real PKCS#11 command execution for info and list-slots\n- Add comprehensive scrolling system with PageUp/PageDown support\n- Fix scrolling logic consistency between render and scroll methods\n- Disable tracing for interactive mode to prevent TUI corruption\n- Add demo script and comprehensive documentation\n- Support both SoftHSM2 and Kryoptic HSM providers\n\nTUI Features:\n- Menu-driven interface with hierarchical navigation\n- Real-time status feedback with emojis and progress indicators\n- Scrollable command output for large results (tested with 146+ lines)\n- Graceful error handling and recovery\n- Clean terminal management and proper cleanup\n\nArchitecture:\n- crates/rust-hsm-cli/src/commands/interactive.rs (765 lines)\n- Modular command execution with real PKCS#11 integration\n- Consistent error handling and status management\n- Memory-safe PKCS#11 lifecycle (initialize/finalize)\n\nTested extensively in Docker with multiple HSM providers and various\noutput sizes. Foundation ready for expanding to full PKCS#11 functionality.",
          "timestamp": "2025-12-30T17:12:52Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/7fd8aacb7998f4f28423040374fbe3d248bb6bf9"
        },
        "date": 1767495118452,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 918.4761151296584,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.91676727551825,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11681.615240302506,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1025.9464104279327,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17943.01942977802,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8524.157975151056,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18257.64383645679,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28474.306778764316,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 397282.58710420725,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 287663.82454808016,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 269943.4198591975,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31236.91953994265,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32798.52065552436,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 613557.1589849311,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28232.3499817619,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 397061.7431010522,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23512.151079677977,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 114844.58082876443,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4808.810818593286,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9689.644560582372,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 391.927356233168,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1356.1921877308494,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "79948367cda75a3b7071137eab4478696416f162",
          "message": "fix: Remove double backslashes in cargo audit command\n\nGitHub Actions YAML doesn't need escaped backslashes for line continuation\nwhen using the | (literal) block scalar. Single backslashes work correctly\nfor shell line continuation.",
          "timestamp": "2026-01-09T05:51:14Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/79948367cda75a3b7071137eab4478696416f162"
        },
        "date": 1768099898990,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 890.1382632181214,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 172.9138856998477,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11724.407026390234,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1025.6032624029535,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17916.0033266435,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8638.417773579124,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18294.41866557583,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27633.637653373597,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 411671.71650638914,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 273044.99781564,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 295499.54197570996,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31406.522255289798,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32132.664202733973,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 644795.2130403384,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28123.36708699851,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 415855.74795814825,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23579.04426588296,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 116523.7696837778,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4762.025399881559,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9719.132617953337,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 384.56938124270994,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1351.039480318881,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "distinct": true,
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T09:54:40-06:00",
          "tree_id": "b9a877a3823921b76d2e5dccb44c2e091dc1b078",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1768147045642,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 900.5859230026774,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 170.56182108719923,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11633.320528925204,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1026.1980143478902,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18025.18912028425,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8570.650356376213,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18345.55391831679,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28584.806260758607,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 399064.5925949574,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 290733.17091040185,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 289383.6706582321,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31809.00347481554,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32875.76838889667,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 634461.4057126904,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28778.320025278877,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 409476.9341642986,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 24044.28765431624,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115493.71252229028,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4786.771355270915,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9569.009881150983,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 386.3482755074279,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1346.7383720454177,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1768704662648,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 899.0675482755219,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.74324646970229,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11606.211458673299,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1020.7284011777817,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17941.409814453527,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8650.602843210938,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18592.005140317582,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28511.440500615277,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 407767.14864743635,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 290643.6011904762,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 291441.52808622003,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31948.88178913738,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 33244.99031240983,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 634139.5360635155,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28784.416807566384,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 406507.36997861776,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23554.562495200757,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115865.45703129527,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4722.874477425746,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9469.099770790972,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 378.45179066129936,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1312.4847062719602,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1769309611806,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 896.9371336942381,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.9886211093817,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11481.311983297905,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1011.3149967091811,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17778.59322258692,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8565.131486759507,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18193.0581839471,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28415.58128618014,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 410549.47942326014,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 293083.23563892144,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 290998.8243647496,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31447.72758720455,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32826.16902194429,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 631640.1167270936,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28638.639366788226,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 410448.373803543,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23692.235959507125,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 109381.18687338252,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4725.1994128656215,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9602.402905303024,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 385.80372835630476,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1327.731157596218,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1769915235130,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 909.5810906095576,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.7440254245648,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11948.476258616645,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1028.4150248637843,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18332.10813743948,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8675.931404615942,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18410.015342906787,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28700.597661245698,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 404161.244169974,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 291728.9021657954,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 292650.9493596797,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31682.34520322957,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32120.36141830668,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 641469.7354578811,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28844.09593084801,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 409031.41361256543,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23966.435486429964,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 112705.51851300847,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4821.462218347052,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9559.957087264627,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 387.65923122305446,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1348.2106763617037,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1770520045854,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 898.5886299711585,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.05397097731898,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11621.528649392427,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1015.1101377242559,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18121.260224921083,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8505.265865255156,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18327.357392999387,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28723.432978752127,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 403222.5546568173,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 294103.80687967624,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 294000.04704000754,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31451.347595890442,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32874.44984608182,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 655119.1006524985,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28636.753096205743,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 407202.59958139574,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21918.11567329383,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 111733.09198985463,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4378.535996207137,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9506.487797662392,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 375.2976279073238,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1325.4131942497745,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1771124823662,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1422.1356552447369,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 190.83696102627965,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15737.488617861356,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1069.3408743251791,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 23199.896806859004,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10070.60501173729,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24040.58820587975,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44631.30082389382,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 471653.6175832469,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 313036.0742771997,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 312067.007027749,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 50128.93161210633,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 53479.424860873274,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 846568.0132741865,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44337.99384765997,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 469920.3954850048,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 35582.30079426812,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 108524.37240355439,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6753.123758691439,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 11927.475225441209,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 481.43820767565023,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1107.474190480112,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1771729547642,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 908.1075441978666,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.58976449194918,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11724.492253276232,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 997.4319319534382,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18068.198777650217,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8608.851000761711,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18731.776323109654,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28341.63459810712,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 405979.2625792675,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 294594.1964943291,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 270074.64863288216,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31621.17328466202,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32842.87966368892,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 569385.2916391464,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28153.29582188198,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 405847.45006047125,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23793.93311810928,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 112471.76958583396,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4812.963891508478,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9569.028194376053,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 392.0464778313124,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1355.7753195040455,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1772334449652,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 897.4269852956049,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.18327823474706,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 10953.79513949439,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1018.3459711086693,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16856.226167403227,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8334.514056157956,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16872.756134343585,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24769.212859184547,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 267741.9182101988,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 235166.85088069984,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 236370.85641888698,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 27233.768129519445,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 28569.534819406257,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 457950.94429484714,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24544.466965356467,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 301244.7432792298,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 20839.229098565804,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 103904.09236658196,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4428.50732909106,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9539.264950031422,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 353.8836318649647,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1333.8822169730695,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1772939053846,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 904.8305882975038,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.1717459997491,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11057.629045295367,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1025.0987431489832,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16728.360861523965,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8323.797036528484,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16758.81220242634,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24622.560766017716,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 303125.8335960424,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 234006.80491788703,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 235888.0003774208,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 27074.077383127977,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 28141.8393731349,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 473632.8587532089,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24490.01982712005,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 303622.82757866866,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 20513.9398375378,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 105889.57834769902,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4378.367676227766,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9615.811779330967,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 356.08004468605156,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1350.758696846362,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1773544064842,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 901.205898205153,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 172.4366023036702,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 10978.715125836936,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1013.9057169073849,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16728.09781788655,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8344.427249361359,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16761.300971954322,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24271.12595209559,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 304388.0582476988,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 234912.72992083442,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 222363.546609623,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 27208.84091426059,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 27968.663908956405,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 476444.57996645826,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 23743.212409152533,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 304610.58582707867,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 20809.255290857203,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 103282.73856246953,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4455.576256162842,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9698.510173058276,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 359.49850706021994,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1355.3820744811183,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1774148842478,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 901.1659735949357,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.45829337767833,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 10981.994580605315,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1020.4551666798203,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16641.83150678138,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8288.274131020042,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16841.986128266548,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24471.54913226334,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 278842.0248392476,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 232071.32944381787,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 232222.22738271614,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 22734.39272572183,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 27563.350225991908,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 464511.33407655143,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 24622.82752792721,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 297863.72139018954,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 20803.428405001145,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 105034.07305329849,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4407.119472337348,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9648.750737646993,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 354.7504479948295,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1353.7471911776404,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1774753724908,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 903.9417283004268,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 174.70325699666367,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11624.708830105577,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1018.0494258516833,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17620.207699960283,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8445.807560247746,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18049.92899157935,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27459.069510986923,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 407003.72001400095,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 267479.80527470174,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 293982.7608509037,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31436.457488478536,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32752.693581520143,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 635590.5271587833,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28307.922255122317,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 408266.5817472177,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22336.974706950063,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115583.41886506329,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4596.789822633784,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9672.818837389083,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 386.33421227199744,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1333.9545292785276,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1775358490932,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 905.0933421858703,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 174.42090254514633,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11714.194276632103,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1027.7266889131126,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18153.63713566104,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8639.35065258199,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18418.41782843907,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27978.44540565948,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 403574.0518027653,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 292961.3115291994,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 268138.20915852865,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31072.96180014368,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32456.42562577611,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 630286.5282557451,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27896.80414211748,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 402822.9834681447,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22920.839214438663,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115378.84644229326,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4901.643619138369,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9601.905017955563,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 397.22810415530626,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1354.3379593816169,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "07381028c296f9102bbe6cbbd2fbd746ea5448e9",
          "message": "feat: Refactor TUI into modular structure and fix display issues\n\n- Split TUI code into organized module structure (commands/tui/)\n  - app.rs: Core application state and event handling\n  - commands.rs: Command execution and HSM interaction\n  - menu.rs: Menu categories and navigation\n  - ui.rs: UI rendering and display formatting\n  - mod.rs: Module exports and entry point\n\n- Fix literal \\n characters showing in TUI command output\n- Update list-slots to display all slots with proper formatting\n- Add comprehensive TUI testing infrastructure (15 unit tests)\n- Create integration test framework for real HSM testing\n- Make TUI navigation methods public for testing access\n- Validate scrolling functionality with 18+ real HSM slots\n\nAll tests passing, TUI fully functional with real PKCS#11 data.\nModular architecture enables easier maintenance and testing.",
          "timestamp": "2026-01-11T15:54:40Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/07381028c296f9102bbe6cbbd2fbd746ea5448e9"
        },
        "date": 1775963319566,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 904.8964016686,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.22919023083108,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11811.342621300717,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1027.088451357882,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17996.91460895944,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8646.509922734787,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18398.241716835604,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27873.367944623424,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 401081.31522584887,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 266368.33413243835,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 294122.83746183757,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31237.387904633502,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32544.540458070915,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 656064.6617330605,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28299.815032408947,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 389532.4831137668,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23319.90573161307,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115436.3841630516,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4653.831275905552,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9569.050170338662,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 390.9506405034262,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1346.7305731623371,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "0321eeb35a71d6990b20647cd81cce7d5134c7af",
          "message": "Merge pull request #1 from testingapisname/copilot/fix-ci-cd-pipeline-issue\n\nfix: replace rand with HSM RNG to resolve RUSTSEC-2026-0097",
          "timestamp": "2026-04-12T07:29:59-05:00",
          "tree_id": "6fa64d7b2893c0c1c5f0fd0a2c460cab8969d002",
          "url": "https://github.com/testingapisname/rust-hsm/commit/0321eeb35a71d6990b20647cd81cce7d5134c7af"
        },
        "date": 1775997161397,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 842.6716094412591,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 157.41218993954263,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12299.39078657556,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 935.4978358380165,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16567.817544589794,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8138.820938777185,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16564.140160453513,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26135.05866536619,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 314691.03634052083,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 238309.71684039445,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 235198.93125605638,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28926.898833956708,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29859.03549343549,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 510641.77458229504,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26338.149176116356,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 315107.5146840102,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22158.13105914094,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 98644.03903936488,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4453.235725531406,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12467.114867757571,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 347.59040494483776,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1231.5479328431002,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "8cebe4c450cfd32081487edeb260c3980274a78b",
          "message": "Merge pull request #2 from testingapisname/copilot/fix-cargo-fmt-issues\n\nfix: apply cargo fmt to tui module",
          "timestamp": "2026-04-12T07:40:21-05:00",
          "tree_id": "f564ee34bbc9f677a2627b4dddaee41805c10cec",
          "url": "https://github.com/testingapisname/rust-hsm/commit/8cebe4c450cfd32081487edeb260c3980274a78b"
        },
        "date": 1775997788855,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1428.8671632494452,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 191.1789409575271,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15683.12066498941,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1064.118638842433,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 23604.61328562054,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10073.055844820143,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24124.742287440513,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44524.82659806282,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 471693.66326732765,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 313081.15689749096,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 310231.43264875596,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 48093.06199868995,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 52850.826428372864,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 860155.8602418759,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44382.26981579583,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 476303.8818766373,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 36126.61946603411,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 108761.14529836446,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6651.6950314897895,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 11901.511658601807,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 465.0880795897417,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1059.645629917577,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "email": "eilersjames15@gmail.com",
            "name": "James Eilers",
            "username": "testingapisname"
          },
          "committer": {
            "email": "noreply@github.com",
            "name": "GitHub",
            "username": "web-flow"
          },
          "distinct": true,
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T16:20:49-05:00",
          "tree_id": "eb12f1d9f35702f37ff35ab450831f8f88726567",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1776461011614,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1431.1500338123506,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 190.93906167626503,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15698.779357109866,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1073.1638467068722,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 23450.03477640157,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10118.464964106768,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24102.820704901453,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44625.04696786194,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 473758.5158093217,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 309187.8254201863,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 290525.38610823813,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 50033.92299979386,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 54368.923593176914,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 864677.9074794638,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 45232.740543190936,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 460948.4475256287,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 36369.37611244829,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 107131.99089806605,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6736.628802321712,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 11787.890582913547,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 480.5075528243336,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1070.7128992787443,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1776568129001,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 896.4180033006111,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 174.53154807479518,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11149.430464792997,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1020.8491284214729,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17942.665289626915,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8603.122968049895,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18455.639471297607,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28440.0679603864,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 397981.4381457248,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 264322.3040446599,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 289549.5766785189,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31367.884430676033,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32653.5090440424,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 633809.9584220668,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28451.088595551842,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 399156.9804572742,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23724.387151631097,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115447.3121556784,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4729.36090348954,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9396.93126295132,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 387.66567231713935,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1317.424327937058,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1777172965548,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 900.9273118691245,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.05337097195542,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11840.785015628653,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1011.6990449480079,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16174.796496797875,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 6940.484512447621,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18628.898190090767,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28224.44530497642,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 393369.36596725596,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 293932.6423956686,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 295063.5862028267,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 32652.890629795893,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 33554.54727869266,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 642384.5313804843,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 29271.31405368476,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 406210.1406299507,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 24208.256855415217,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115253.31526161349,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4706.4590879748275,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9549.097352474562,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 393.793269906049,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1346.867737857516,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1777777828014,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 847.2066098517489,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 157.37613394265134,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12214.241708117732,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 951.3707235220019,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16624.07578450676,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8105.268635349962,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16628.620383229834,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26287.274698340378,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 317176.36909179715,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 227422.61945373088,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 236068.4220714532,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28829.82618497793,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29421.092922991465,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 507923.60828931327,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26314.86152856715,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 315157.1688801205,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22105.80812423818,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 99072.87602614732,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4555.286925224145,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12460.03754458513,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 351.2374664949312,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1234.941554908984,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1778382654969,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 820.1421532710854,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 157.50056730129336,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12179.903013868283,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 946.2913064671895,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16507.22884565609,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8097.324660126943,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16589.283190344773,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26135.31822363469,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 318335.4874034648,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 239250.47610844744,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 240738.7791655031,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28245.475780916793,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29382.019731789173,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 511467.09220728744,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26116.7114045933,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 317807.3833011288,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22137.489750342243,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 97106.61140653101,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4462.505095065192,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12399.954070570122,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 502.790790562094,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1235.5712766349939,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1778987466978,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 910.2272036327531,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 174.7946102151858,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11448.440688032968,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1022.3692552790394,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17849.786195260953,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8519.457930746348,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18150.223592604438,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27842.558129692865,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 396432.11100099114,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 256759.1855598634,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 284367.1976750138,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 29068.229529716744,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 31786.092313169294,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 626809.9136255939,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28468.470315071947,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 401210.0495093201,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23478.830078071805,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110819.28698870752,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4561.668373642972,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9686.459008358446,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 370.86279649729585,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1327.1657639860243,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1779592306272,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 902.3803331331914,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 174.4789561105514,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11589.776611691721,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1022.2207902044752,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17812.74459124917,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8547.94662935659,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18073.423645026392,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28495.207960877222,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 351454.31796775054,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 285653.89032033226,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 284173.25474995596,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31006.69434530915,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32249.34678948078,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 610843.6973147311,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28510.35125322951,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 393555.141010807,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23241.188219692445,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110515.310791157,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4500.590207399799,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9665.266685004899,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 380.8131063563328,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1322.0126044912154,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1780197179705,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 909.5929382406042,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 175.06408036844604,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11655.478960928038,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1027.4466340108509,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17872.16824430253,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8545.682140276347,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18360.435171690267,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27727.683096982564,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 395738.6858309721,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 285916.87824515655,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 288295.76839471154,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31439.125992297413,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32916.565722531785,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 618421.5408591112,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28265.546898760724,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 344780.03034064267,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22142.11696351865,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110400.86554278586,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4684.015385304295,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9492.367187544494,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 387.7984070932237,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1354.9125742661456,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1780802056536,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 843.2428563543046,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.81297819333633,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12470.85249999439,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 950.5598246042221,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16389.912074677683,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8206.379278170161,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16480.75822035499,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26128.926393769194,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 319109.5566930038,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 234741.78403755868,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 224815.0895888132,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28657.02300528493,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29499.76075694026,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 513631.7876440737,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26147.947176963033,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 297615.5045773265,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21988.083338353947,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 99132.00020619456,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4461.760039406265,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12387.677828212143,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 345.6146054852134,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1232.600457861766,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1781406831972,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 844.0271289225443,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.13514406049515,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12145.275961316811,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 944.0398834949051,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16622.62225855558,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8220.767730921776,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16651.680154527592,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26497.071278711566,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 316419.6483944867,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 237002.7681923325,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 236095.17468681975,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 29211.46000629799,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29897.010777274445,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 501002.004008016,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25008.002560819463,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 316720.2979704563,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22173.89299056634,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 97395.07141980587,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4551.044055016661,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12454.435447913806,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 352.3294033008417,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1234.5919833991823,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1782011652460,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 838.9852835437182,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 154.81037142918615,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12106.01870089345,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 939.9683745760436,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16235.379229235112,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8057.777487697788,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16322.37873207109,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25986.37794068349,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 316027.658740693,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 229555.76368611463,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 223113.68534723183,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28865.177108067182,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29242.707453615218,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 503235.8062340851,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26086.448403091974,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 315190.94267307135,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21954.889727175367,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 99122.5670365921,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4444.818599396767,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12458.994334895277,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 337.8308438263143,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1231.5330692614446,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1782616331032,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 841.1705756648411,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.1448647348578,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12583.621309507002,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 943.7161996246653,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16133.65376920873,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8073.180474657803,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16562.708069020115,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26364.36929310271,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 318784.03019522334,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 237612.09350511103,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 224613.1039284832,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 29085.138599410966,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29626.22371117039,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 506282.9716785306,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26427.5920975157,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 317424.0404271258,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22277.34131515621,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 99184.70175160184,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4447.0031512353735,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12436.168257376949,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 347.712871645514,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1235.6723482304592,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1783220965697,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1707.796964117649,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 202.15605333842186,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 16004.43514906851,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1215.932667290813,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 21175.80791001129,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10533.485212145446,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 21146.03025574009,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 33503.351675301594,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 396825.3968253968,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 295272.6843239732,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 296394.65541157365,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 36870.11102327831,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 38005.73278473325,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 573059.3345635007,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 33499.76014171739,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 372878.32234585215,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 28268.32748744321,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 125938.87430796589,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 5710.328293625995,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 15978.412525541493,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 447.1488243822456,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1585.5139832027478,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1783834027285,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 841.7321932732938,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.16822397359334,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11989.326621868147,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 943.5094119403984,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16427.720003311828,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8116.8712578179675,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16437.235730342545,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25906.54782815047,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 280280.0558317871,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 225554.412746531,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 228715.71551424442,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28883.16873778242,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29287.448102641963,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 449139.4488160684,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26033.666737825355,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 303595.1740511133,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22143.60749481397,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 95635.02613705264,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4487.394997200763,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12448.308399371608,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 347.6535419690311,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1235.3508696660112,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1784438521288,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 885.0475151919292,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 172.2661319213556,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11350.665648436287,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 981.8456734970398,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17341.144709771666,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8366.261544395149,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 17672.378143650985,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26603.61255775644,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 379745.87406107836,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 255549.25200733938,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 278433.64369403484,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 29688.619817628747,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 31124.31612096403,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 580976.5053101252,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25154.61282774574,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 383218.11242086545,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21435.280671421584,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 113089.16628404832,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4451.782564967533,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9614.034952785474,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 549.8284568204427,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1364.1838230062071,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1785043910290,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 837.618169077248,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.08040011073217,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12143.214153353252,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 945.3903757936198,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16430.921285042637,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8126.481863967894,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16391.593866134444,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25725.28584651368,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 307637.40624750045,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 214903.10019212335,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 227547.85331355184,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28386.913632815274,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29166.33854535803,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 490580.8477237049,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25312.610742671997,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 305397.5971317058,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21956.654051837024,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 96034.35725165036,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4483.251469161506,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12460.928757879668,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 336.56630398595877,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1232.3368238780934,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1785648394105,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 894.6456993683408,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.6552484867682,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11405.707872447687,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1003.892472595392,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17072.141406498613,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8432.283367894452,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 17741.17261344859,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27174.961642541643,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 378309.2602540725,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 278714.5684104908,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 279778.19184950175,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 30480.98382861884,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32212.0739872685,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 601576.129459183,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26872.64729972891,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 380676.8434276143,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21884.155783675997,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 113628.61623071154,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4594.201107478119,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9469.139223049551,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 384.3127235643191,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1293.768143966172,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "f4879c15c54663646d3d626be875cc424f81a4a3",
          "message": "Merge pull request #4 from testingapisname/copilot/fix-pipeline-error\n\nfix: collapse match arms to satisfy clippy collapsible_match in objects.rs",
          "timestamp": "2026-04-17T21:20:49Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/f4879c15c54663646d3d626be875cc424f81a4a3"
        },
        "date": 1786246873743,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 887.6927524946608,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.18208976597137,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11579.456376945582,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1004.1807055313386,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17533.315051930174,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8526.60445542368,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 17444.079514301007,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28056.834167837103,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 397630.124458229,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 290559.15203217074,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 288661.93645973457,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31501.559642217886,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32686.019405036,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 633175.8835969456,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28249.960167556164,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 344113.2545543389,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23336.449527226872,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110773.1299834062,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4792.449093886858,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9598.131973162856,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 381.4892911606993,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1342.584167876939,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1786847435041,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 892.9332973112134,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.53951220326897,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11568.782427297145,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1011.1161093950785,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17654.899676032594,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8510.936723908957,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16429.803663846218,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27258.2655238548,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 403577.3092693636,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 287910.6325396597,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 287049.4758476571,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31213.90891781378,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32534.31231248036,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 533931.3364301351,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27316.612652617914,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 397690.2152299445,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22736.894567655676,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 115342.38232770155,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4760.052874667332,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9547.65319639198,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 354.5207658482375,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1323.5945715468781,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1787452317411,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1640.770872221654,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 238.63297477694798,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 23105.659407792707,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1748.206331562785,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 29255.916716596763,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 12803.32025943624,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 33996.075493045086,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 70654.10154124857,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 718969.2856321179,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 437234.9263259149,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 449361.45736907853,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 80050.20749013781,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 82371.78008711639,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 1232984.8096271453,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 69492.51009726172,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 717761.7318155066,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 56560.958006882334,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 164566.7943704991,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 9337.03328839108,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 17765.428830803834,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 629.5482738057037,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1710.455291384098,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1788056164689,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 890.403603926395,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.64567262932798,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11638.032064640423,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1002.8221219591751,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17663.119794457805,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8560.003656833564,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18159.353410798714,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27612.440619446446,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 377136.4781487124,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 256245.99615631005,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 277227.9423587662,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31460.312186969895,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32928.07651958134,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 632207.1616427271,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28284.254494933724,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 377851.8367377783,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 23134.192660631114,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 113251.30918513419,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4859.7708268151655,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9414.357309128141,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 389.1396902840318,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1311.4200636096434,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1788660952038,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1419.3549888865925,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 189.11987603903216,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15415.645893981055,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1039.7236181724807,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 23099.137339616915,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10023.251939850064,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24093.645252877264,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 45040.3786995041,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 464144.8131817127,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 308693.42421267746,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 294500.49770584115,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 50282.79041328431,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 54141.85165132648,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 864154.8565502939,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44473.85648820198,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 432133.44280713884,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 35988.518223146086,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 105774.43812618467,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6936.246186798659,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 11902.018772816169,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 476.7082130904399,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1099.3109123449492,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1789265736221,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 895.7926714377421,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.8858912719413,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11437.135555675519,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1006.8283906919439,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17771.048474088922,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8425.749765342869,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 17910.5931845178,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27064.522362602893,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 392316.866486724,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 264730.9539315194,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 286820.593718629,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 30333.437275911732,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 31735.936695692355,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 624703.2659486744,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26904.314268218794,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 389748.0668495884,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22321.04991076044,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110776.32045373981,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4665.032474690566,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9715.389604610846,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 394.08328091040494,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1353.5587495932557,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "id": "94d007b1ee9bf4d9e8b0ad1871eab371a081eadd",
          "message": "fix: ignore unpatched transitive lru advisory",
          "timestamp": "2026-08-15T03:35:28Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/94d007b1ee9bf4d9e8b0ad1871eab371a081eadd"
        },
        "date": 1789870537952,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1705.0137908335457,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 200.6813936038425,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15918.689879087999,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1198.5691577280575,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 21155.48733145952,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10482.356098215483,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 21356.021971075403,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 33720.89886428013,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 394293.7804099078,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 295504.7812673609,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 282065.16833649244,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 37047.410311924374,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 37971.0402470244,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 624219.7253433209,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 32507.99859305382,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 393827.9287013918,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 28487.480037398363,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 123755.63706926852,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 5766.696749601377,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 16042.006957739257,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 443.86455217524394,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1586.3670911827305,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "d211530639533843a2b44ef36571bf684733de0e",
          "message": "Merge pull request #5 from testingapisname/copilot/fix-failing-github-actions-job\n\nFix Security workflow failure by upgrading vulnerable `cryptoki` lockfile entry",
          "timestamp": "2026-09-20T14:05:46Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/d211530639533843a2b44ef36571bf684733de0e"
        },
        "date": 1790494568846,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1807.5596773057703,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 231.41031959417404,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 19859.85298942423,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1500.015765165692,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 27722.225518086812,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 11061.675255320057,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 29158.718485986028,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 59064.233535254265,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 598694.8452373825,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 359815.7743235463,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 384831.4822939035,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 65247.319966332376,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 67547.48588257545,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 1026083.0306388392,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 59282.515570552714,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 599297.6231856265,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 47060.10799353583,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 141110.1985984935,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 7445.578406035684,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 14792.86439558723,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 475.98087687805514,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1491.3151917624045,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "d211530639533843a2b44ef36571bf684733de0e",
          "message": "Merge pull request #5 from testingapisname/copilot/fix-failing-github-actions-job\n\nFix Security workflow failure by upgrading vulnerable `cryptoki` lockfile entry",
          "timestamp": "2026-09-20T14:05:46Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/d211530639533843a2b44ef36571bf684733de0e"
        },
        "date": 1791099999697,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 841.846506126538,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 156.8943479266153,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 12022.92724133213,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 939.3734041220081,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 16275.36882427061,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8123.210253700853,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 16380.08077345431,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25797.078119743845,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 303364.92373405816,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 229139.1699662707,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 219575.60427206295,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 28582.061098157086,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 29169.384280968843,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 485979.49166545173,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 25784.692659355846,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 303162.592161428,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 21564.132809181145,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 97738.5259857419,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4582.682172385656,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12441.707489982558,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 352.8029399774594,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1233.8570167992593,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "d211530639533843a2b44ef36571bf684733de0e",
          "message": "Merge pull request #5 from testingapisname/copilot/fix-failing-github-actions-job\n\nFix Security workflow failure by upgrading vulnerable `cryptoki` lockfile entry",
          "timestamp": "2026-09-20T14:05:46Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/d211530639533843a2b44ef36571bf684733de0e"
        },
        "date": 1791706675124,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 883.7145633774015,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 173.18604340644245,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11416.67199444693,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1006.0275334846708,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 17477.243754769104,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8417.244847215221,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18046.280769811026,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 26711.998709276224,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 380037.3956797349,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 279257.84435284784,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 277549.5703532651,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 30314.93580509194,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 31366.86116211711,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 582404.3983180161,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27113.247152973483,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 381720.1838364405,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22642.671472951064,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 113438.87686436795,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4475.111888985004,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9699.50167840177,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 390.0837740012207,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1328.0679159057834,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5dfb8bfaf244b559348d906c03b9b23a81690163",
          "message": "Merge pull request #6 from testingapisname/copilot/fix-failing-github-actions-job-again\n\nRoute Trivy database downloads through GHCR",
          "timestamp": "2026-10-13T15:02:23Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/5dfb8bfaf244b559348d906c03b9b23a81690163"
        },
        "date": 1792306685358,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1712.364187259216,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 202.50331274156795,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15510.825780853747,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1212.8307989940101,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 21022.191445733944,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 10379.516646668799,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 21195.601488779048,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 33334.8222887289,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 398184.279684638,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 301459.0618593995,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 303438.5658279625,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 36788.48314462067,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 37620.404103332716,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 656987.05735497,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 33117.01300438867,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 399045.4832041756,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 28069.891784953194,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 126378.47319638962,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 5688.3429697655465,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 16046.56327545017,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 439.7443667493348,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1591.490339351257,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5dfb8bfaf244b559348d906c03b9b23a81690163",
          "message": "Merge pull request #6 from testingapisname/copilot/fix-failing-github-actions-job-again\n\nRoute Trivy database downloads through GHCR",
          "timestamp": "2026-10-13T15:02:23Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/5dfb8bfaf244b559348d906c03b9b23a81690163"
        },
        "date": 1792894584477,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1660.3060342494568,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 205.29591862844984,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 18715.502649740865,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1455.7230339026542,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 27907.51672218402,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 11070.019199841301,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 27789.91270632621,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 56187.16168305272,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 475683.0809041784,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 382397.4792358169,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 380810.2118066398,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 62688.14278854412,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 68254.54029202022,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 994075.3111455725,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 56162.484808047855,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 594311.2526892584,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 42661.024035220944,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 138227.69972520333,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 7596.460231847004,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 15185.682938125936,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 536.6769192709755,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1399.86758372552,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5dfb8bfaf244b559348d906c03b9b23a81690163",
          "message": "Merge pull request #6 from testingapisname/copilot/fix-failing-github-actions-job-again\n\nRoute Trivy database downloads through GHCR",
          "timestamp": "2026-10-13T15:02:23Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/5dfb8bfaf244b559348d906c03b9b23a81690163"
        },
        "date": 1793499056454,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 2193.4960998103898,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 271.08962474022906,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 21523.65061777182,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1809.3498879198212,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 27447.960040161855,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 14625.014625014624,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 27451.893302177265,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 43219.843786196616,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 568944.7213308755,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 431503.18449350155,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 429088.78705181676,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 47354.62839402461,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 48433.74941152994,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 906076.1466393636,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 43469.34020496663,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 574244.007763779,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 36543.69712583822,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 154373.87500038595,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6713.003396376938,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 19027.859069020134,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 471.56652390367407,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1869.9919511806438,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5dfb8bfaf244b559348d906c03b9b23a81690163",
          "message": "Merge pull request #6 from testingapisname/copilot/fix-failing-github-actions-job-again\n\nRoute Trivy database downloads through GHCR",
          "timestamp": "2026-10-13T15:02:23Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/5dfb8bfaf244b559348d906c03b9b23a81690163"
        },
        "date": 1794103850939,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 915.8410237725221,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 166.25127732103252,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11604.772996714457,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1015.2067205547869,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 18004.65888553322,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8584.787481868929,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18172.883731343718,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27701.04588068827,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 392406.1560677764,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 266791.88098947774,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 285733.87889455276,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 30586.708117773505,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 31879.98842118821,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 619264.0665832724,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27575.389736770845,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 387050.8275146692,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22861.70997360387,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 114186.27435307766,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4638.360914573452,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9734.872689281943,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 379.0936321618246,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1354.417019365888,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "5dfb8bfaf244b559348d906c03b9b23a81690163",
          "message": "Merge pull request #6 from testingapisname/copilot/fix-failing-github-actions-job-again\n\nRoute Trivy database downloads through GHCR",
          "timestamp": "2026-10-13T15:02:23Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/5dfb8bfaf244b559348d906c03b9b23a81690163"
        },
        "date": 1794708636474,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1789.2887094272076,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 223.49541500944073,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 21948.981786734912,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1676.4246315193514,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 31587.83186176154,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 12236.136885173888,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 32658.414538481084,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 68975.12618999336,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 656762.685371268,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 419315.3419097298,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 414387.5352229405,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 77616.61119666186,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 81348.16690040707,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 1128923.007450892,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 68756.30839129491,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 657125.2086372537,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 55156.954630095395,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 153345.06934264034,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 9096.51750743049,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 16452.201255171338,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 591.7887278260906,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1591.7994566997438,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "34b9d6c53762a473bbd877a18c11433b66fbcfe2",
          "message": "Merge pull request #8 from testingapisname/special-robot\n\nFix Cargo Audit: bump rustix to 1.1.6",
          "timestamp": "2026-11-15T03:13:09Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/34b9d6c53762a473bbd877a18c11433b66fbcfe2"
        },
        "date": 1795313495388,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 911.2973754343973,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 176.08048895523333,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 11647.496440525088,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1018.0992388567919,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 14989.82940075159,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 8490.440443296084,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 18330.750530583573,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 27997.495903966348,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 398041.63515503716,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 270539.347242663,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 288142.91888776835,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 31370.305120135723,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 32969.590827596076,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 629025.7648953302,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 28246.608712158017,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 399664.2820031174,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 22793.820321784922,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 110915.40703736074,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 4547.527391121735,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 9668.705667775925,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 374.9132638164161,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1350.8813541710203,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "34b9d6c53762a473bbd877a18c11433b66fbcfe2",
          "message": "Merge pull request #8 from testingapisname/special-robot\n\nFix Cargo Audit: bump rustix to 1.1.6",
          "timestamp": "2026-11-15T03:13:09Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/34b9d6c53762a473bbd877a18c11433b66fbcfe2"
        },
        "date": 1795918292558,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1379.4122120411487,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 177.9716013492084,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15916.009308955523,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1240.812681681344,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 23712.190911591468,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 9192.251152892139,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 24323.739239785857,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 49171.26745825851,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 444357.5478573079,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 312703.25711712614,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 312447.2745224243,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 53365.03928200542,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 56945.921874750864,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 830840.8109006314,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 48820.87815089948,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 483526.26031119755,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 38138.97078173449,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 114467.81622878912,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6212.753764587081,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12642.634199033497,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 440.26608837070233,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1232.5502317219086,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "34b9d6c53762a473bbd877a18c11433b66fbcfe2",
          "message": "Merge pull request #8 from testingapisname/special-robot\n\nFix Cargo Audit: bump rustix to 1.1.6",
          "timestamp": "2026-11-15T03:13:09Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/34b9d6c53762a473bbd877a18c11433b66fbcfe2"
        },
        "date": 1796523092977,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 1345.7916677354497,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 178.3628154225104,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 15732.893231866661,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1257.7887625781077,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 24159.327868171244,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 9314.593117149077,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 23936.40957686173,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 50174.75868449811,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 484299.0255903605,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 314038.7900713496,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 310458.7338251,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 57439.70554109351,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 59973.68354765928,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 836680.0535475235,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 50363.01662382453,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 485173.1097655644,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 38503.685187709314,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 114402.86281723913,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 6334.6081943478075,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 12634.235594634087,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 445.127971086766,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1240.3575841763713,
            "unit": "ops/sec"
          }
        ]
      },
      {
        "commit": {
          "author": {
            "name": "James Eilers",
            "username": "testingapisname",
            "email": "eilersjames15@gmail.com"
          },
          "committer": {
            "name": "GitHub",
            "username": "web-flow",
            "email": "noreply@github.com"
          },
          "id": "8e1d2d133fa520e9227ec447c3b5705aed45f1c9",
          "message": "Merge pull request #9 from testingapisname/scaling-memory\n\nFix cargo audit failures",
          "timestamp": "2026-12-08T03:12:35Z",
          "url": "https://github.com/testingapisname/rust-hsm/commit/8e1d2d133fa520e9227ec447c3b5705aed45f1c9"
        },
        "date": 1797127928255,
        "tool": "customBiggerIsBetter",
        "benches": [
          {
            "name": "RSA-2048 Sign",
            "value": 2306.0724514463363,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-4096 Sign",
            "value": 286.0223546720559,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-256 Sign",
            "value": 22458.60654228192,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P-384 Sign",
            "value": 1896.5595196515428,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Verify",
            "value": 28353.672367645057,
            "unit": "ops/sec"
          },
          {
            "name": "ECDSA-P256 Verify",
            "value": 15236.562875200361,
            "unit": "ops/sec"
          },
          {
            "name": "RSA-2048 Encrypt",
            "value": 28486.489997253902,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 43768.92458876907,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 608390.9276744865,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-384 Hash (1KB)",
            "value": 458530.50144895643,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-512 Hash (1KB)",
            "value": 458148.1651165987,
            "unit": "ops/sec"
          },
          {
            "name": "HMAC-SHA256",
            "value": 48004.869613973635,
            "unit": "ops/sec"
          },
          {
            "name": "AES-CMAC",
            "value": 49328.19925435494,
            "unit": "ops/sec"
          },
          {
            "name": "Random (32 bytes)",
            "value": 985474.1115950884,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1KB)",
            "value": 44211.59670181488,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1KB)",
            "value": 612647.4948843934,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (10KB)",
            "value": 37432.85481667259,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (10KB)",
            "value": 167262.67934740792,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (100KB)",
            "value": 7306.04923342009,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (100KB)",
            "value": 20186.547926700223,
            "unit": "ops/sec"
          },
          {
            "name": "AES-256-GCM Encrypt (1MB)",
            "value": 532.2778334865673,
            "unit": "ops/sec"
          },
          {
            "name": "SHA-256 Hash (1MB)",
            "value": 1991.1093780495085,
            "unit": "ops/sec"
          }
        ]
      }
    ]
  }
}