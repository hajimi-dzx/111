# Metadata for CodeQL queries

Metadata tells users important information about CodeQL queries. You must include the correct query metadata in a query to be able to view query results in source code.

## About query metadata

Any query that is run as part of an analysis includes a number of properties, known as query metadata. Metadata is included at the top of each query file as the content of a QLDoc comment. This metadata tells the CodeQL [extension for VS Code](https://docs.github.com/en/code-security/codeql-for-vs-code/) and the [Code scanning feature in GitHub](https://docs.github.com/en/code-security/code-scanning/automatically-scanning-your-code-for-vulnerabilities-and-errors/about-code-scanning-with-codeql) how to handle the query and display its results correctly. It also gives other users information about what the query results mean. For more information on query metadata, see the [query metadata style guide](https://github.com/github/codeql/blob/main/docs/query-metadata-style-guide.md) in our [open source repository](https://github.com/github/codeql) on GitHub.

> Note
>
> The exact metadata requirement depends on how you are going to run your query. For more information, see the section on query metadata in “[About CodeQL queries](https://codeql.github.com/docs/writing-codeql-queries/about-codeql-queries/).”

## Metadata properties

The following properties are supported by all query files:

## Example

Here is the metadata for one of the standard Java queries:

![](./images/NLzybgfhQooEfpxbjGOcDe0bnfg.png)

For more examples of query metadata, see the standard CodeQL queries in our [GitHub repository](https://github.com/github/codeql).
