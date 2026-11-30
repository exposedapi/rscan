@echo off
chcp 65001 >nul
cd /d "%~dp0.."
if not exist r1scan.exe (
  echo 找不到 r1scan.exe, 正在构建...
  go build -o r1scan.exe ./cmd/r1scan
  if errorlevel 1 ( echo 构建失败, 请检查 Go 环境。 & pause & exit /b 1 )
)
r1scan.exe serve %*