# Contributing to ThreatHarvester

Thank you for your interest in contributing to ThreatHarvester! We welcome contributions from the community to help make this tool better.

## How to Contribute

### Reporting Bugs
1. Check the [Issue Tracker](https://github.com/yourusername/indiFinder/issues) to see if the bug has already been reported.
2. If not, create a new issue using the **Bug Report** template.
3. Provide as much detail as possible, including steps to reproduce, expected behavior, and your environment.

### Requesting Features
1. Check existing issues to see if the feature has already been requested.
2. If not, create a new issue using the **Feature Request** template.
3. Describe the use case and the problem you are trying to solve.

### Submitting Pull Requests
1. Fork the repository.
2. Create a new branch for your feature or fix: `git checkout -b feature/my-new-feature` or `git checkout -b fix/issue-number`.
3. Make your changes. Ensure your code follows the project's coding standards.
4. Run tests (if applicable) and ensure the project builds: `cargo check` and `cargo test`.
5. Format your code using `cargo fmt`.
6. Commit your changes with clear, descriptive messages.
7. Push your branch to your fork.
8. Submit a Pull Request to the appropriate branch (see "Branching Strategy" below).

## Branching Strategy

The project maintains specific branches for different types of contributions. Please ensure you target the correct branch for your Pull Request:

| Branch     | Purpose |
|------------|---------|
| **`main`** | The stable branch containing the latest release-ready code. |
| **`feat`** | Target branch for new features. |
| **`fix`**  | Target branch for bug fixes. |
| **`docs`** | Target branch for documentation updates. |
| **`refactor`** | Target branch for code refactoring that implies no functional changes. |
| **`test`** | Target branch for adding or updating tests. |
| **`chore`**| Target branch for maintenance tasks (e.g., dependency updates, build scripts). |

### Branch Naming Convention
When creating a new branch, please use the convention: `type/description`.
- Example: `feat/add-virustotal-source`
- Example: `fix/resolve-memory-leak`

## Coding Standards
- We follow standard Rust coding conventions.
- Use `rustfmt` to format your code before submitting.
- Ensure your code allows for `clippy` lints where possible.

## License
By contributing, you agree that your contributions will be licensed under the MIT License.
