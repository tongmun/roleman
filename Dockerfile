# RoleMan 이미지 (linux/amd64).
# 빌드 문맥에 미리 빌드한 정적 실행 파일 artifacts/backend/roleman이 있어야 한다.
# 만드는 법은 k8s/README.md의 "이미지 만들기"에 있다.
# 셸과 외부 프로그램을 쓰지 않으므로 빈 이미지에 실행 파일만 담는다.
FROM scratch
COPY artifacts/backend/roleman /usr/local/bin/roleman
USER 65532:65532
EXPOSE 8080 8443
ENTRYPOINT ["/usr/local/bin/roleman"]
CMD ["serve"]
