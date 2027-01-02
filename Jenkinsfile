pipeline {
    agent none

    triggers {
        cron('TZ=UTC\n0 3 * * *\n0 4 * * *')
    }

    options {
        disableConcurrentBuilds()
        timeout(time: 45, unit: 'MINUTES')
    }

    environment {
        CGO_ENABLED = '0'
        BUILD_IMAGE = 'casjaysdev/go:latest'

        // Provider values are project-resolved; bind credentials only inside publishing stages.
        GIT_FQDN = 'github.com'
        GIT_CREDENTIALS_ID = 'github-token'
        // Optional mirror settings: DOCKER_USERNAME, DOCKER_ORG, DOCKER_REGISTRY and Jenkins Secret text credential DOCKER_TOKEN.
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                script {
                    def projectVariables = [:]
                    readFile('IDEA.md').readLines().each { line ->
                        def match = line =~ /^\s*(project_name|project_org|internal_name):\s*([^\s#]+)\s*(?:#.*)?$/
                        if (match.matches()) {
                            projectVariables[match[0][1]] = match[0][2]
                        }
                    }
                    ['project_name', 'project_org', 'internal_name'].each { key ->
                        if (!projectVariables[key]) {
                            error("IDEA.md is missing ${key} in Project variables")
                        }
                    }
                    env.PROJECT_NAME = projectVariables.project_name
                    env.PROJECT_ORG = projectVariables.project_org
                    env.INTERNAL_NAME = projectVariables.internal_name
                    def tempRoot = env.TMPDIR ?: "${env.HOME}/.local/tmp"
                    env.PROJECT_TMP_DIR = "${tempRoot}/${env.PROJECT_ORG}/${env.INTERNAL_NAME}"
                    env.BINDIR = "${env.PROJECT_TMP_DIR}/go/bin"
                    env.RELDIR = "${env.PROJECT_TMP_DIR}/go/release"
                    env.GO_CACHE = "${env.PROJECT_TMP_DIR}/go/mod"
                    env.GO_BUILD = "${env.PROJECT_TMP_DIR}/go/build"
                    env.REGISTRY = "ghcr.io/${env.PROJECT_ORG}/${env.INTERNAL_NAME}".toLowerCase()
                    env.DOCS_URL = "https://${env.GIT_FQDN}/${env.PROJECT_ORG}/${env.INTERNAL_NAME}/tree/main/docs"
                    env.PATH = "${env.PROJECT_TMP_DIR}/bin:${env.PATH}"
                }
                sh '''
                    set -eu
                    mkdir -p "$PROJECT_TMP_DIR/bin" "$BINDIR" "$RELDIR" "$GO_CACHE" "$GO_BUILD"
                    for tool in go govulncheck staticcheck cyclonedx-gomod; do
                        cat > "$PROJECT_TMP_DIR/bin/$tool" <<'WRAPPER'
#!/bin/sh
set -eu
tool=${0##*/}
container="${INTERNAL_NAME}-tool-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
exec docker run --rm --name "$container" \
    -v "$WORKSPACE:/app" \
    -v "$GO_CACHE:/project-tmp/go/mod" \
    -v "$GO_BUILD:/project-tmp/go/build" \
    -v "$RELDIR:/project-tmp/go/release" \
    -w /app \
    -e CGO_ENABLED -e GOOS -e GOARCH -e LDFLAGS \
    -e GOMODCACHE=/project-tmp/go/mod \
    -e GOCACHE=/project-tmp/go/build \
    -e GOFLAGS=-buildvcs=false \
    "$BUILD_IMAGE" "$tool" "$@"
WRAPPER
                        chmod 0755 "$PROJECT_TMP_DIR/bin/$tool"
                    done
                '''
                script {
                    if ((env.TAG_NAME ?: '') ==~ /^(\d{14}|[vV]?[0-9]+\.[0-9]+\.[0-9]+)-beta$/) {
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME
                    } else if ((env.TAG_NAME ?: '') ==~ /^[vV]?[0-9]+\.[0-9]+\.[0-9]+$/) {
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^[vV]', '')
                    } else if (env.TAG_NAME) {
                        env.BUILD_TYPE = 'dev'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else if (env.BRANCH_NAME == 'main') {
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        env.BUILD_TYPE = 'dev'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    }
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +\"%Y-%m-%dT%H:%M:%SZ\"", returnStdout: true).trim()
                    env.OFFICIAL_SITE = sh(script: '''
                        set -eu
                        if [ -f site.txt ]; then SITE="$(head -n 1 site.txt)"; else SITE="${OFFICIAL_SITE:-}"; fi
                        if [ "$SITE" != "$(printf '%s' "$SITE" | tr -d '\n')" ]; then echo "OFFICIAL_SITE must be one line" >&2; exit 1; fi
                        case "$SITE" in ''|http://*|https://*) ;; *) echo "OFFICIAL_SITE must be an http(s) URL" >&2; exit 1 ;; esac
                        if printf '%s' "$SITE" | grep -q '[^A-Za-z0-9._~:/?#@!&()*+,;=%-]'; then echo "OFFICIAL_SITE has characters outside a URL" >&2; exit 1; fi
                        printf '%s' "$SITE"
                    ''', returnStdout: true).trim()
                    env.LDFLAGS = "-s -w -X 'main.Version=${env.VERSION}' -X 'main.CommitID=${env.COMMIT_ID}' -X 'main.BuildEpoch=${env.BUILD_EPOCH}' -X 'main.OfficialSite=${env.OFFICIAL_SITE}'"
                }
            }
        }
        stage('Quality') {
            agent { label 'amd64' }
            steps {
                sh '''
                    docker run --rm \
                        -v "$WORKSPACE:/app" \
                        -w /app \
                        "$BUILD_IMAGE" \
                        sh -c 'shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh'
                '''
                sh 'go vet ./...'
                sh 'staticcheck ./...'
            }
        }
        stage('Test') {
            agent { label 'amd64' }
            steps {
                sh '''
                    set -eu
                    mkdir -p "$PROJECT_TMP_DIR/runs"
                    COVDIR=$(mktemp -d "$PROJECT_TMP_DIR/runs/${INTERNAL_NAME}-XXXXXX")
                    trap 'rm -r -- "$COVDIR"' EXIT
                    container="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
                    docker run --rm --name "$container" \
                        -v "$WORKSPACE:/app" \
                        -v "$COVDIR:/cov" \
                        -v "$GO_CACHE:/usr/local/share/go/pkg/mod" \
                        -v "$GO_BUILD:/usr/local/share/go/cache" \
                        -w /app \
                        -e CGO_ENABLED=0 \
                        -e GOFLAGS=-buildvcs=false \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        "$BUILD_IMAGE" sh -c 'set -eu; mkdir -p /cov/data; TMPDIR=/cov go test -timeout 45m -v -cover ./... -args -test.gocoverdir=/cov/data; go tool covdata textfmt -i=/cov/data -o=/cov/coverage.out'
                    coverage_container="${PROJECT_NAME}-$(head -c6 /dev/urandom | od -An -tx1 | tr -d ' \n' | cut -c1-8)"
                    PCT=$(docker run --rm --name "$coverage_container" \
                        -v "$WORKSPACE:/app" \
                        -v "$COVDIR:/cov" \
                        -w /app \
                        "$BUILD_IMAGE" go tool cover -func=/cov/coverage.out | awk '/^total:/ {gsub("%", "", $3); print int($3)}')
                    if [ "$PCT" -lt 60 ]; then
                        echo "coverage ${PCT}% is below the 60% threshold" >&2
                        exit 1
                    fi
                '''
            }
        }
        stage('Build') {
            when { expression { env.BUILD_TYPE in ['release', 'beta', 'devel'] } }
            parallel {
                stage('Linux amd64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-linux-amd64 ./src
                        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-linux-amd64 ./src/client
                        CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-linux-amd64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-linux-amd64" "${RELDIR}/redxt-cli-linux-amd64" "${RELDIR}/redxt-agent-linux-amd64" binaries/
                    '''
                        stash name: 'binaries-linux-amd64', includes: 'binaries/redxt-*'
                    }
                }
                stage('Linux arm64') {
                    agent { label 'arm64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-linux-arm64 ./src
                        CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-linux-arm64 ./src/client
                        CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-linux-arm64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-linux-arm64" "${RELDIR}/redxt-cli-linux-arm64" "${RELDIR}/redxt-agent-linux-arm64" binaries/
                    '''
                        stash name: 'binaries-linux-arm64', includes: 'binaries/redxt-*'
                    }
                }
                stage('Darwin amd64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-darwin-amd64 ./src
                        CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-darwin-amd64 ./src/client
                        CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-darwin-amd64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-darwin-amd64" "${RELDIR}/redxt-cli-darwin-amd64" "${RELDIR}/redxt-agent-darwin-amd64" binaries/
                    '''
                        stash name: 'binaries-darwin-amd64', includes: 'binaries/redxt-*'
                    }
                }
                stage('Darwin arm64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-darwin-arm64 ./src
                        CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-darwin-arm64 ./src/client
                        CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-darwin-arm64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-darwin-arm64" "${RELDIR}/redxt-cli-darwin-arm64" "${RELDIR}/redxt-agent-darwin-arm64" binaries/
                    '''
                        stash name: 'binaries-darwin-arm64', includes: 'binaries/redxt-*'
                    }
                }
                stage('Windows amd64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-windows-amd64.exe ./src
                        CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-windows-amd64.exe ./src/client
                        CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-windows-amd64.exe ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-windows-amd64.exe" "${RELDIR}/redxt-cli-windows-amd64.exe" "${RELDIR}/redxt-agent-windows-amd64.exe" binaries/
                    '''
                        stash name: 'binaries-windows-amd64', includes: 'binaries/redxt-*'
                    }
                }
                stage('Windows arm64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-windows-arm64.exe ./src
                        CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-windows-arm64.exe ./src/client
                        CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-windows-arm64.exe ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-windows-arm64.exe" "${RELDIR}/redxt-cli-windows-arm64.exe" "${RELDIR}/redxt-agent-windows-arm64.exe" binaries/
                    '''
                        stash name: 'binaries-windows-arm64', includes: 'binaries/redxt-*'
                    }
                }
                stage('FreeBSD amd64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-freebsd-amd64 ./src
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-freebsd-amd64 ./src/client
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=amd64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-freebsd-amd64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-freebsd-amd64" "${RELDIR}/redxt-cli-freebsd-amd64" "${RELDIR}/redxt-agent-freebsd-amd64" binaries/
                    '''
                        stash name: 'binaries-freebsd-amd64', includes: 'binaries/redxt-*'
                    }
                }
                stage('FreeBSD arm64') {
                    agent { label 'amd64' }
                    steps { sh '''
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-freebsd-arm64 ./src
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-cli-freebsd-arm64 ./src/client
                        CGO_ENABLED=0 GOOS=freebsd GOARCH=arm64 go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o /project-tmp/go/release/redxt-agent-freebsd-arm64 ./src/agent
                        mkdir -p binaries
                        cp "${RELDIR}/redxt-freebsd-arm64" "${RELDIR}/redxt-cli-freebsd-arm64" "${RELDIR}/redxt-agent-freebsd-arm64" binaries/
                    '''
                        stash name: 'binaries-freebsd-arm64', includes: 'binaries/redxt-*'
                    }
                }
            }
        }
        stage('Compile gate') {
            when { expression { env.BUILD_TYPE == 'dev' } }
            agent { label 'amd64' }
            steps { sh 'go build -buildvcs=false ./...' }
        }
        stage('Security') {
            parallel {
                stage('Secrets') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            set -eu
                            container="redxt-trufflehog-$(head -c4 /dev/urandom | od -An -tx1 | tr -d ' \n')"
                            docker run --rm --name "$container" \
                                -v "$WORKSPACE:/work" -w /work \
                                trufflesecurity/trufflehog:3.100.1@sha256:9c7a8325d43a4af2960d3f21d61a08981d8a1bf0542e007efa2e47097e386452 \
                                git file://. --results=verified --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Vulnerabilities') {
                    agent { label 'amd64' }
                    steps { sh 'test ! -f go.sum || govulncheck ./...' }
                }
                stage('Workflow policy') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            set -eu
                            if grep -R -nE "pull_request_target|uses:.*@[[:xdigit:]]{1,39}([^[:xdigit:]]|$)" .github/workflows .gitea/workflows .forgejo/workflows; then
                                exit 1
                            fi
                            if grep -nE "agent \\{ docker \\{ image ['\"][^'\"]+['\"]" Jenkinsfile | grep -vE '@sha256:[0-9a-f]{64}'; then
                                exit 1
                            fi
                            if grep -nE '^[[:space:]]*image:[[:space:]]*[^[:space:]@]+:[^[:space:]@]+([[:space:]]*(#.*)?)?$' .gitlab-ci.yml; then
                                exit 1
                            fi
                        '''
                    }
                }
                stage('Image scan') {
                    agent { label 'amd64' }
                    steps {
                        sh 'docker build -f docker/Dockerfile -t redxt:ci .'
                        sh 'docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$PWD:/work" -w /work aquasec/trivy:0.70.0@sha256:be1190afcb28352bfddc4ddeb71470835d16462af68d310f9f4bca710961a41e image --exit-code 1 --severity HIGH,CRITICAL redxt:ci'
                    }
                }
            }
        }
        stage('Release') {
            when { tag pattern: '^[vV]?[0-9]+\\.[0-9]+\\.[0-9]+$', comparator: 'REGEXP' }
            agent { label 'amd64' }
            steps {
                unstash 'binaries-linux-amd64'
                unstash 'binaries-linux-arm64'
                unstash 'binaries-darwin-amd64'
                unstash 'binaries-darwin-arm64'
                unstash 'binaries-windows-amd64'
                unstash 'binaries-windows-arm64'
                unstash 'binaries-freebsd-amd64'
                unstash 'binaries-freebsd-arm64'
                sh 'mkdir -p binaries && cyclonedx-gomod mod -json -output binaries/redxt-sbom.cdx.json'
                sh 'printf "%s\
" "$VERSION" > binaries/version.txt'
                sh '''tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='binaries' --exclude='*.tar.gz' -czf "binaries/redxt-$VERSION-source.tar.gz" .'''
                sh '''
                    cd binaries
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha512sum > SHA512SUMS
                '''
                archiveArtifacts artifacts: 'binaries/**', fingerprint: true
            }
        }
        stage('Release: Beta') {
            when { tag pattern: '^([0-9]{14}|[vV]?[0-9]+\\.[0-9]+\\.[0-9]+)-beta$', comparator: 'REGEXP' }
            agent { label 'amd64' }
            steps {
                unstash 'binaries-linux-amd64'
                unstash 'binaries-linux-arm64'
                unstash 'binaries-darwin-amd64'
                unstash 'binaries-darwin-arm64'
                unstash 'binaries-windows-amd64'
                unstash 'binaries-windows-arm64'
                unstash 'binaries-freebsd-amd64'
                unstash 'binaries-freebsd-arm64'
                sh '''
                    set -eu
                    test "$TAG_NAME" = "$VERSION"
                    mkdir -p binaries
                    cyclonedx-gomod mod -json -output binaries/redxt-sbom.cdx.json
                    printf '%s
' "$VERSION" > binaries/version.txt
                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='binaries' --exclude='*.tar.gz' -czf "binaries/redxt-$VERSION-source.tar.gz" .
                    cd binaries
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha512sum > SHA512SUMS
                '''
                archiveArtifacts artifacts: 'binaries/**', fingerprint: true
            }
        }
        stage('Release channel artifacts') {
            when { branch 'main' }
            agent { label 'amd64' }
            steps {
                unstash 'binaries-linux-amd64'
                unstash 'binaries-linux-arm64'
                unstash 'binaries-darwin-amd64'
                unstash 'binaries-darwin-arm64'
                unstash 'binaries-windows-amd64'
                unstash 'binaries-windows-arm64'
                unstash 'binaries-freebsd-amd64'
                unstash 'binaries-freebsd-arm64'
                sh 'mkdir -p binaries && cyclonedx-gomod mod -json -output binaries/redxt-sbom.cdx.json'
                sh 'printf "%s\
" "$VERSION" > binaries/version.txt'
                sh '''tar --exclude='.git' --exclude='.github' --exclude='.gitea' --exclude='.forgejo' --exclude='binaries' --exclude='*.tar.gz' -czf "binaries/redxt-$VERSION-source.tar.gz" .'''
                sh '''
                    cd binaries
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS
                    find . -maxdepth 1 -type f ! -name SHA256SUMS ! -name SHA512SUMS -print0 | sort -z | xargs -0 sha512sum > SHA512SUMS
                '''
                archiveArtifacts artifacts: 'binaries/**', fingerprint: true
            }
        }
        stage('Docker publish') {
            when { anyOf { branch 'main'; expression { env.BUILD_TYPE in ['release', 'beta'] } } }
            agent { label 'amd64' }
            steps {
                withCredentials([string(credentialsId: env.GIT_CREDENTIALS_ID, variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        REGISTRY_HOST="${REGISTRY%%/*}"
                        echo "$REGISTRY_TOKEN" | docker login "$REGISTRY_HOST" -u "$PROJECT_ORG" --password-stdin
                        docker buildx create --name redxt-builder --use 2>/dev/null || docker buildx use redxt-builder
                        TAG_ARGS="-t $REGISTRY:$COMMIT_ID"
                        MIRROR_TAGS="$COMMIT_ID"
                        if [ "$BUILD_TYPE" = beta ]; then
                            TAG_ARGS="$TAG_ARGS -t $REGISTRY:beta"
                            MIRROR_TAGS="$MIRROR_TAGS beta"
                        elif [ "$BUILD_TYPE" = release ]; then
                            TAG_ARGS="$TAG_ARGS -t $REGISTRY:$VERSION -t $REGISTRY:latest -t $REGISTRY:$(date -u +%y%m)"
                            MIRROR_TAGS="$MIRROR_TAGS $VERSION latest $(date -u +%y%m)"
                        fi
                        docker buildx build -f docker/Dockerfile --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="$VERSION" --build-arg BUILD_DATE="$BUILD_DATE" \
                            --build-arg BUILD_EPOCH="$BUILD_EPOCH" --build-arg COMMIT_ID="$COMMIT_ID" \
                            --build-arg OFFICIAL_SITE="$OFFICIAL_SITE" \
                            --label "org.opencontainers.image.vendor=$PROJECT_ORG" \
                            --label "org.opencontainers.image.authors=$PROJECT_ORG" \
                            --label "org.opencontainers.image.title=$PROJECT_NAME" \
                            --label "org.opencontainers.image.base.name=$PROJECT_NAME" \
                            --label "org.opencontainers.image.description=$PROJECT_NAME - standard image (alpine)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=$VERSION" \
                            --label "org.opencontainers.image.created=$BUILD_DATE" \
                            --label "org.opencontainers.image.revision=$COMMIT_ID" \
                            --label "org.opencontainers.image.url=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --label "org.opencontainers.image.source=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --label "org.opencontainers.image.documentation=$DOCS_URL" \
                            --label "maintainer={maintainer_name} <{maintainer_email}>" \
                            --label "org.opencontainers.image.schema-version=$VERSION" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \
                            --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \
                            --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME" \
                            --annotation "manifest:org.opencontainers.image.base.name=$PROJECT_NAME" \
                            --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - standard image (alpine)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=$VERSION" \
                            --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \
                            --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \
                            --annotation "manifest:org.opencontainers.image.url=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --annotation "manifest:org.opencontainers.image.source=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \
                            --annotation "manifest:maintainer={maintainer_name} <{maintainer_email}>" \
                            --annotation "manifest:org.opencontainers.image.schema-version=$VERSION" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            $TAG_ARGS --push .
                    '''
                }
                script {
                    if (env.DOCKER_USERNAME) {
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh '''
                                printf '%s' "$DOCKER_TOKEN" | docker login "${DOCKER_REGISTRY:-docker.io}" -u "$DOCKER_USERNAME" --password-stdin
                                DEST="$(printf '%s' "${DOCKER_REGISTRY:-docker.io}/${DOCKER_ORG:-$DOCKER_USERNAME}/$INTERNAL_NAME" | tr '[:upper:]' '[:lower:]')"
                                MIRROR_TAGS="$COMMIT_ID"
                                if [ "$BUILD_TYPE" = beta ]; then MIRROR_TAGS="$MIRROR_TAGS beta"; fi
                                if [ "$BUILD_TYPE" = release ]; then MIRROR_TAGS="$MIRROR_TAGS $VERSION latest $(date -u +%y%m)"; fi
                                for tag in $MIRROR_TAGS; do docker buildx imagetools create -t "$DEST:$tag" "$REGISTRY:$tag"; done
                            '''
                        }
                    }
                }
            }
        }
        stage('Docker AIO') {
            when { anyOf { branch 'main'; expression { env.BUILD_TYPE in ['release', 'beta'] } } }
            agent { label 'amd64' }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}-aio"
                    def mirrorTags = "${COMMIT_ID}-aio"
                    if (env.BUILD_TYPE == 'release') {
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}-aio -t ${REGISTRY}:latest-aio -t ${REGISTRY}:${yymm}-aio"
                        mirrorTags += " ${VERSION}-aio latest-aio ${yymm}-aio"
                    } else if (env.BUILD_TYPE == 'beta') {
                        tags += " -t ${REGISTRY}:beta-aio"
                        mirrorTags += ' beta-aio'
                    }
                    withCredentials([string(credentialsId: env.GIT_CREDENTIALS_ID, variable: 'REGISTRY_TOKEN')]) {
                        sh """
                            REGISTRY_HOST=\"\${REGISTRY%%/*}\"
                            echo \"\$REGISTRY_TOKEN\" | docker login \"\$REGISTRY_HOST\" -u \"\$PROJECT_ORG\" --password-stdin
                            docker buildx create --name redxt-builder --use 2>/dev/null || docker buildx use redxt-builder
                            docker buildx build -f docker/Dockerfile.aio --platform linux/amd64,linux/arm64 \\
                                --build-arg VERSION=\"\$VERSION\" --build-arg BUILD_DATE=\"\$BUILD_DATE\" \\
                                --build-arg BUILD_EPOCH=\"\$BUILD_EPOCH\" --build-arg COMMIT_ID=\"\$COMMIT_ID\" \\
                                --build-arg OFFICIAL_SITE=\"\$OFFICIAL_SITE\" \\
                                --label \"org.opencontainers.image.vendor=\$PROJECT_ORG\" \\
                                --label \"org.opencontainers.image.authors=\$PROJECT_ORG\" \\
                                --label \"org.opencontainers.image.title=\$PROJECT_NAME-aio\" \\
                                --label \"org.opencontainers.image.base.name=\$PROJECT_NAME\" \\
                                --label \"org.opencontainers.image.description=\$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)\" \\
                                --label \"org.opencontainers.image.licenses=MIT\" \\
                                --label \"org.opencontainers.image.version=\$VERSION\" \\
                                --label \"org.opencontainers.image.created=\$BUILD_DATE\" \\
                                --label \"org.opencontainers.image.revision=\$COMMIT_ID\" \\
                                --label \"org.opencontainers.image.url=https://\$GIT_FQDN/\$PROJECT_ORG/\$INTERNAL_NAME\" \\
                                --label \"org.opencontainers.image.source=https://\$GIT_FQDN/\$PROJECT_ORG/\$INTERNAL_NAME\" \\
                                --label \"org.opencontainers.image.documentation=\$DOCS_URL\" \\
                                --label \"maintainer={maintainer_name} <{maintainer_email}>\" \\
                                --label \"org.opencontainers.image.schema-version=\$VERSION\" \\
                                --label \"org.opencontainers.image.vcs-type=Git\" \\
                                --label \"com.github.containers.toolbox=false\" \\
                                --annotation \"manifest:org.opencontainers.image.vendor=\$PROJECT_ORG\" \\
                                --annotation \"manifest:org.opencontainers.image.authors=\$PROJECT_ORG\" \\
                                --annotation \"manifest:org.opencontainers.image.title=\$PROJECT_NAME-aio\" \\
                                --annotation \"manifest:org.opencontainers.image.base.name=\$PROJECT_NAME\" \\
                                --annotation \"manifest:org.opencontainers.image.description=\$PROJECT_NAME - all-in-one (debian + postgresql + valkey + tor)\" \\
                                --annotation \"manifest:org.opencontainers.image.licenses=MIT\" \\
                                --annotation \"manifest:org.opencontainers.image.version=\$VERSION\" \\
                                --annotation \"manifest:org.opencontainers.image.created=\$BUILD_DATE\" \\
                                --annotation \"manifest:org.opencontainers.image.revision=\$COMMIT_ID\" \\
                                --annotation \"manifest:org.opencontainers.image.url=https://\$GIT_FQDN/\$PROJECT_ORG/\$INTERNAL_NAME\" \\
                                --annotation \"manifest:org.opencontainers.image.source=https://\$GIT_FQDN/\$PROJECT_ORG/\$INTERNAL_NAME\" \\
                                --annotation \"manifest:org.opencontainers.image.documentation=\$DOCS_URL\" \\
                                --annotation \"manifest:maintainer={maintainer_name} <{maintainer_email}>\" \\
                                --annotation \"manifest:org.opencontainers.image.schema-version=\$VERSION\" \\
                                --annotation \"manifest:org.opencontainers.image.vcs-type=Git\" \\
                                --annotation \"manifest:com.github.containers.toolbox=false\" \\
                                ${tags} --push .
                        """
                    }
                    if (env.DOCKER_USERNAME) {
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh """
                                printf '%s' \"\$DOCKER_TOKEN\" | docker login \"\${DOCKER_REGISTRY:-docker.io}\" -u \"\$DOCKER_USERNAME\" --password-stdin
                                DEST=\"\$(printf '%s' \"\${DOCKER_REGISTRY:-docker.io}/\${DOCKER_ORG:-\$DOCKER_USERNAME}/${INTERNAL_NAME}\" | tr '[:upper:]' '[:lower:]')\"
                                for tag in ${mirrorTags}; do docker buildx imagetools create -t \"\$DEST:\$tag\" \"${REGISTRY}:\$tag\"; done
                            """
                        }
                    }
                }
            }
        }
        stage('Docker devel') {
            when { expression { env.BUILD_TYPE == 'devel' } }
            agent { label 'amd64' }
            steps {
                withCredentials([string(credentialsId: env.GIT_CREDENTIALS_ID, variable: 'REGISTRY_TOKEN')]) {
                    sh '''
                        echo "$REGISTRY_TOKEN" | docker login "${REGISTRY.split('/')[0]}" -u "$PROJECT_ORG" --password-stdin
                        docker buildx create --name redxt-builder --use 2>/dev/null || docker buildx use redxt-builder
                        docker buildx build -f docker/Dockerfile.dev --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="$VERSION" --build-arg BUILD_DATE="$BUILD_DATE" \
                            --build-arg BUILD_EPOCH="$BUILD_EPOCH" --build-arg COMMIT_ID="$COMMIT_ID" \
                            --build-arg OFFICIAL_SITE="$OFFICIAL_SITE" \
                            --label "org.opencontainers.image.vendor=$PROJECT_ORG" \
                            --label "org.opencontainers.image.authors=$PROJECT_ORG" \
                            --label "org.opencontainers.image.title=$PROJECT_NAME-devel" \
                            --label "org.opencontainers.image.base.name=$PROJECT_NAME" \
                            --label "org.opencontainers.image.description=$PROJECT_NAME - development image (alpine, debug mode)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=$VERSION" \
                            --label "org.opencontainers.image.created=$BUILD_DATE" \
                            --label "org.opencontainers.image.revision=$COMMIT_ID" \
                            --label "org.opencontainers.image.url=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --label "org.opencontainers.image.source=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --label "org.opencontainers.image.documentation=$DOCS_URL" \
                            --label "maintainer={maintainer_name} <{maintainer_email}>" \
                            --label "org.opencontainers.image.schema-version=$COMMIT_ID" \
                            --label "org.opencontainers.image.vcs-type=Git" \
                            --label "com.github.containers.toolbox=false" \
                            --annotation "manifest:org.opencontainers.image.vendor=$PROJECT_ORG" \
                            --annotation "manifest:org.opencontainers.image.authors=$PROJECT_ORG" \
                            --annotation "manifest:org.opencontainers.image.title=$PROJECT_NAME-devel" \
                            --annotation "manifest:org.opencontainers.image.base.name=$PROJECT_NAME" \
                            --annotation "manifest:org.opencontainers.image.description=$PROJECT_NAME - development image (alpine, debug mode)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=$COMMIT_ID" \
                            --annotation "manifest:org.opencontainers.image.created=$BUILD_DATE" \
                            --annotation "manifest:org.opencontainers.image.revision=$COMMIT_ID" \
                            --annotation "manifest:org.opencontainers.image.url=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --annotation "manifest:org.opencontainers.image.source=https://$GIT_FQDN/$PROJECT_ORG/$INTERNAL_NAME" \
                            --annotation "manifest:org.opencontainers.image.documentation=$DOCS_URL" \
                            --annotation "manifest:maintainer={maintainer_name} <{maintainer_email}>" \
                            --annotation "manifest:org.opencontainers.image.schema-version=$COMMIT_ID" \
                            --annotation "manifest:org.opencontainers.image.vcs-type=Git" \
                            --annotation "manifest:com.github.containers.toolbox=false" \
                            -t "$REGISTRY:devel" --push .
                    '''
                }
                script {
                    if (env.DOCKER_USERNAME) {
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh '''
                                printf '%s' "$DOCKER_TOKEN" | docker login "${DOCKER_REGISTRY:-docker.io}" -u "$DOCKER_USERNAME" --password-stdin
                                DEST="$(printf '%s' "${DOCKER_REGISTRY:-docker.io}/${DOCKER_ORG:-$DOCKER_USERNAME}/$INTERNAL_NAME" | tr '[:upper:]' '[:lower:]')"
                                docker buildx imagetools create -t "$DEST:devel" "$REGISTRY:devel"
                            '''
                        }
                    }
                }
            }
        }
    }
}
