import Darwin
import KcSecretCore
import KcSecretMacRuntime
import KcSecretProtocol

let localAuth = SystemLocalAuthenticator()
let coordinator = UnlockCoordinator(localAuthenticator: localAuth)
let runner = AppRunner(
    authorizer: coordinator,
    localAuthenticator: localAuth,
    daemonClient: UnixSocketIPCClient()
)
let exitCode = runner.run(arguments: Array(CommandLine.arguments.dropFirst()))
Darwin.exit(exitCode)
