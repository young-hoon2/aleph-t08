# ALEPH T08 - Passkey Private Workspace

SKT ALEPH T08 교육용 프로젝트입니다.

WebAuthn 기반 패스키 인증을 이용하여 비밀번호 없이 로그인하고,
인증된 사용자만 자신의 비공개 자료에 접근할 수 있도록 구현했습니다.

## 1. 프로젝트 목적

- 비밀번호 없는 사용자 인증 구현
- 서버 기반 인증 및 접근 권한 검증
- 회원별 비공개 데이터 격리
- 다중 패스키 등록 및 삭제
- 패스키 삭제 이후 기존 인증 세션 무효화
- 마지막 패스키 삭제 방지
- 실제 PostgreSQL 환경의 동시성 제어 검증

비공개 자료는 과제 검증을 위해 생성한 가상 데이터입니다.
실제 개인정보나 업무상 기밀정보를 비공개 자료로 사용하지 않습니다.

## 2. 기술 스택

| 구분 | 기술 |
| --- | --- |
| Language | Java 21 |
| Backend | Spring Boot 4.0.10 |
| Security | Spring Security |
| Authentication | WebAuthn / FIDO2 |
| WebAuthn Library | Yubico WebAuthn Server Core 2.10.1 |
| Database | PostgreSQL / Neon |
| Database Access | Spring JDBC |
| Frontend | HTML, CSS, JavaScript |
| Build | Gradle Wrapper 9.9.4 |
| Test | JUnit Jupiter |
| Deployment | Docker, Render |

## 3. 주요 기능

### 공개 영역

- 자기소개 및 포트폴리오 페이지
- 비공개 작업 공간 진입
- 최초 패스키 등록
- 패스키 로그인

### 비공개 영역

- 서버 인증 상태 확인
- 프로젝트 메모, 학습 계획, 회고 열람
- 본인의 패스키 목록 확인
- 패스키 이름, 등록일, 마지막 사용일 확인
- 기존 패스키 재인증을 통한 추가 등록
- 남겨 둘 패스키를 이용한 삭제 재인증
- 마지막 패스키 삭제 제한
- 로그아웃 및 인증 세션 종료

## 4. 시스템 아키텍처

    Browser / WebAuthn
             |
    Spring Boot Application
             |
      Spring Security
             |
    Registration / Login / Management
             |
      Spring JDBC
             |
      Neon PostgreSQL

브라우저의 인증기가 개인키를 관리하며,
서버는 인증에 필요한 공개키와 자격 증명 정보를 저장합니다.

## 5. 데이터베이스

| 테이블 | 역할 |
| --- | --- |
| users | 사용자 식별 및 인증 버전 관리 |
| passkey_credentials | 자격 증명, 공개키, 사용 기록 관리 |
| private_items | 회원별 가상 비공개 자료 관리 |

### 환경 분리

| 환경 | 데이터베이스 | 애플리케이션 역할 |
| --- | --- | --- |
| Deployment | neondb | passkey_app |
| Local Test | passkey_test | passkey_test_app |

별도의 passkey_concurrency 데이터베이스에서 실제 PostgreSQL
동시성 검증을 수행했습니다.

동시성 검증용 데이터베이스는 애플리케이션 실행 및
클라우드 배포에 사용하지 않습니다.

## 6. 보안 설계

- WebAuthn Challenge 일회성 사용 및 만료 처리
- RP ID 및 Origin 검증
- 인증 서명 검증
- 인증기의 사용자 확인 요구
- 세션 기반 사용자 인증
- CSRF 보호
- HttpOnly 세션 쿠키
- HTTPS 배포 환경의 Secure 쿠키
- 회원별 데이터 접근 범위 제한
- 기존 인증기를 통한 패스키 관리 재인증
- 마지막 패스키 삭제 방지
- PostgreSQL 행 잠금과 트랜잭션을 통한 동시 삭제 제어
- auth_version을 이용한 기존 인증 세션 무효화
- 인증 종료 확인 후 비공개 화면 및 DOM 데이터 제거
- DatabaseGuard를 통한 DB 및 접속 역할 검증
- DB 연결정보의 환경변수 관리
- 컨테이너의 비관리자 사용자 실행 설정

## 7. 주요 API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | /api/auth/csrf | CSRF 정보 조회 |
| POST | /api/auth/register/start | 최초 등록 요청 |
| POST | /api/auth/register/finish | 최초 등록 검증 |
| POST | /api/auth/register/cancel | 등록 취소 |
| POST | /api/auth/login/start | 인증 요청 |
| POST | /api/auth/login/finish | 인증 검증 |
| POST | /api/auth/login/cancel | 인증 취소 |
| GET | /api/auth/me | 현재 인증 사용자 |
| GET | /api/private/items | 본인의 비공개 자료 |
| GET | /api/private/items/{id} | 본인의 비공개 자료 상세 조회 |
| GET | /api/auth/passkeys | 본인의 패스키 목록 |
| POST | /api/auth/passkeys/add/reauth/start | 추가 등록 재인증 요청 |
| POST | /api/auth/passkeys/add/reauth/finish | 추가 등록 재인증 검증 |
| POST | /api/auth/passkeys/add/finish | 추가 패스키 등록 |
| POST | /api/auth/passkeys/add/cancel | 추가 등록 취소 |
| POST | /api/auth/passkeys/delete/start | 삭제 재인증 요청 |
| POST | /api/auth/passkeys/delete/finish | 삭제 재인증 및 처리 |
| POST | /api/auth/passkeys/delete/cancel | 삭제 취소 |
| POST | /api/auth/logout | 로그아웃 |

## 8. 로컬 실행

Java 21 및 테스트용 PostgreSQL 환경이 필요합니다.

접속 환경에 맞는 데이터베이스와 최소 권한의
애플리케이션 역할을 먼저 구성해야 합니다.

### 환경변수

| 변수 | 로컬 설정 |
| --- | --- |
| DB_URL | 테스트 DB의 JDBC URL |
| DB_USERNAME | passkey_test_app |
| DB_PASSWORD | 테스트 DB 접속 비밀번호 |
| EXPECTED_DATABASE | passkey_test |
| EXPECTED_DB_ROLE | passkey_test_app |
| PORT | 8086 |
| SERVER_ADDRESS | 127.0.0.1 |
| SESSION_COOKIE_SECURE | false (로컬 HTTP 전용) |
| WEBAUTHN_RP_ID | localhost |
| WEBAUTHN_ORIGIN | http://localhost:8086 |

실제 접속정보는 저장소에 포함하지 않습니다.

Windows에서 환경변수를 설정한 후 다음 명령으로 실행합니다.

    .\gradlew.bat bootRun

접속 주소:

- http://localhost:8086/
- http://localhost:8086/workspace.html

## 9. 빌드 및 테스트

    .\gradlew.bat clean test bootJar

2026-12-14 기준 최종 로컬 회귀 테스트:

- JUnit: 14/14 PASS
- JavaScript 문법 검사: PASS
- 실행 가능한 Spring Boot JAR 생성: PASS

별도 PostgreSQL 동시성 통합 테스트:

- 동일 패스키 동시 삭제: PASS
- 서로 다른 패스키 동시 삭제: PASS
- 실제 PostgreSQL 잠금 경합 관측: PASS
- 마지막 패스키 보호: PASS
- 가상 검증 데이터 정리: PASS

동시성 통합 테스트는 격리된 환경에서 임시 테스트 소스로
수행했으며, 기본 JUnit 14개 테스트와는 별도로 기록합니다.

상세 검증 결과는 [검증 기록](docs/verification.md)을 참고합니다.

## 10. 배포

Dockerfile과 render.yaml을 이용하여 배포하도록 구성했습니다.

배포 환경에서는 다음 정책을 사용합니다.

- HTTPS
- 실제 Render 호스트명에 대응하는 RP ID 및 Origin
- Secure 세션 쿠키
- 운영용 데이터베이스 및 최소 권한 역할
- 환경변수를 통한 DB 접속정보 관리

localhost에서 등록한 패스키는 배포 호스트의 패스키로
그대로 사용하지 않습니다.

2026-12-14 실제 Render 배포 및 HTTPS 인증 검증을 완료했습니다.

- 결과 URL: https://aleph-t08.onrender.com/
- 비공개 작업 공간: https://aleph-t08.onrender.com/workspace.html
- 소스 URL: https://github.com/young-hoon2/aleph-t08
- 검증 대상 애플리케이션 커밋: faf849549188b494d16e509292369e05d456a347
- 배포 환경: Render Free / Docker
- 데이터베이스: Neon PostgreSQL

무료 인스턴스의 유휴 상태 전환으로 첫 접속이 지연될 수 있습니다.

## 11. 프로젝트 범위 및 한계

교육용 구현이며 상용 인증 서비스에 대한 보안 인증이나
독립적인 보안 감사 완료를 의미하지 않습니다.

세션은 서버 메모리 기반으로 관리되므로 서버 재시작 시
다시 로그인해야 할 수 있습니다.

자동 화면 잠금은 서버 인증 상태 확인을 기반으로 하며,
모든 브라우저에 대한 즉각적인 화면 잠금을 보장하지 않습니다.

## 12. 기술 선택 이유

- WebAuthn: 비밀번호를 서버에 저장하지 않는 공개키 기반 인증을 구현하기 위해 선택했습니다.
- Yubico WebAuthn Server Core: WebAuthn 등록 및 인증 검증을 표준 기반 라이브러리로 처리하기 위해 사용했습니다.
- Spring Security: 인증 세션, 접근 권한 및 CSRF 보호를 서버에서 관리하기 위해 사용했습니다.
- PostgreSQL: 사용자별 데이터 관계, 트랜잭션 및 행 잠금을 통한 동시성 제어를 구현하기 위해 선택했습니다.
- Render 및 Neon: HTTPS 배포와 영속적인 관계형 데이터베이스 환경을 구성하기 위해 선택했습니다.

Yubico 라이브러리를 사용하기 위해 별도의 유료 하드웨어 보안키를 구매할 필요는 없습니다.

## 13. 주요 구현 코드 위치

기준 경로: src/main/java/com/aleph/passkey/

| 기능 | 파일 |
| --- | --- |
| 최초 등록 | RegistrationController.java, RegistrationService.java |
| 로그인 및 서명 검증 | LoginController.java, PasskeyLoginService.java |
| 챌린지 관리 | RegistrationChallengeStore.java, LoginChallengeStore.java |
| 로그아웃 및 접근 제어 | SecurityConfig.java |
| 비공개 자료 조회 | PrivateItemsController.java |
| 패스키 목록 | PasskeyManagementController.java |
| 패스키 추가 | PasskeyAdditionController.java, PasskeyAdditionService.java |
| 패스키 삭제 | PasskeyDeletionController.java, PasskeyDeletionService.java |
| 기존 세션 무효화 | AuthVersionFilter.java |
| DB 환경 검증 | DatabaseGuard.java |
| WebAuthn 설정 | WebAuthnConfig.java |

프론트엔드: src/main/resources/static/workspace.html,
workspace.css, workspace.js

## 14. 검증 재현 방법

1. 배포된 비공개 작업 공간에 접속합니다.
2. 새로운 실습용 사용자 ID로 패스키를 등록한 뒤 로그인합니다.
3. 비공개 자료 세 종류와 본인의 패스키 목록을 확인하고 로그아웃합니다.

성공 시 본인의 자료만 표시됩니다.

미인증 상태에서는 비공개 자료가 표시되지 않으며,
보호된 API에 직접 요청해도 HTTP 401로 거부됩니다.

다른 회원의 자료 상세 조회는 HTTP 404로 거부됩니다.
마지막 패스키의 삭제 요청은 HTTP 409로 거부됩니다.

기존 검증 계정은 등록된 인증기 없이는 로그인할 수 없습니다.
공개 소개는 로그인 없이 확인할 수 있으며, 비공개 기능의 검증 결과는 별도의 증빙으로 제공합니다.

## 15. AI 활용 및 직접 검증

- AI에 맡긴 일: 인증 구조 설계 지원, 구현 코드 초안, 테스트 코드 및 검증 절차 작성, 오류 원인 분석, 문서 정리.
- 직접 수행하고 판단한 일: 실제 패스키 등록과 인증, 브라우저 요청 및 DB 결과 확인, 테스트와 배포 환경 분리, 오류 발생 시 재검증, GitHub 업로드 및 Render 배포.
- 채택하지 않은 방법: 실행되지 않은 브라우저 동시 요청을 성공으로 처리하지 않고 실제 PostgreSQL 트랜잭션 검증으로 대체했습니다.

AI가 제시한 예상 결과는 실제 실행 결과와 구분했으며,
확인되지 않은 결과를 성공으로 기록하지 않았습니다.

## 16. 인증기 및 공개키 관리

로컬 검증에서는 Google 비밀번호 관리자를 이용한
실제 패스키 등록 및 인증을 수행했습니다.

서버는 자격 증명 ID와 공개키를 저장하고,
인증기에서 생성한 서명을 등록된 공개키로 검증합니다.
개인키는 애플리케이션 서버에 저장하지 않습니다.

배포 환경에서도 실제 패스키 인증을 검증했으나,
개별 패스키의 정확한 저장 위치 전체를 독립적으로
재확인하지는 못했습니다.

서버에서 마지막 패스키를 삭제하는 것은 제한됩니다.
인증기 분실 또는 인증기 내부에서 직접 삭제하여
사용 가능한 패스키가 없어진 경우에는 로그인할 수 없습니다.
별도의 계정 복구 기능은 제공하지 않습니다.
