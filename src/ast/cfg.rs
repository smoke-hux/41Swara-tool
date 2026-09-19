//! Control Flow Graph (CFG) Construction
//!
//! Builds a CFG from a parsed function body and uses it to flag external calls that
//! are followed by state writes (a CEI violation).
//!
//! ## Scope and limitations
//!
//! `super::parser::parse_statements` emits a *flat*, line-ordered statement list: it
//! never produces `if`/`for`/`while`/`try` statements, so this builder never sees a
//! branch or a loop. The graph it produces is therefore a straight chain of nodes in
//! source order (with `revert` nodes hanging off it as dead-end successors), and
//! `find_reentrancy_patterns` is in practice a linear scan over the function rather
//! than a path-sensitive analysis. It stays directional — a write before the call is
//! never reported — by walking successors from the call node and taking the FIRST
//! later write, one finding per external call.

use super::parser::{FunctionDefinition, Statement};
use petgraph::graph::{DiGraph, NodeIndex};
use petgraph::visit::NodeIndexable;
use petgraph::Direction;
use std::collections::HashSet;

/// Control Flow Graph for a function
#[derive(Debug, Clone)]
pub struct ControlFlowGraph {
    graph: DiGraph<CFGNode, CFGEdge>,
}

/// CFG Node representing a basic block or control point
#[derive(Debug, Clone)]
pub struct CFGNode {
    pub node_type: CFGNodeType,
    pub statements: Vec<StatementInfo>,
}

#[derive(Debug, Clone)]
pub struct StatementInfo {
    pub line: usize,
    pub writes: Vec<String>,  // Variables written
    pub calls: Vec<CallInfo>, // External/internal calls
}

#[derive(Debug, Clone)]
pub struct CallInfo {
    pub is_external: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum CFGNodeType {
    Entry,
    BasicBlock,
    Exit,
    Require,
    Revert,
    ExternalCall,
    Assembly,
    UncheckedBlock,
}

/// CFG Edge representing control flow between nodes.
///
/// Carries no payload: with a flat statement list there are no conditional or loop
/// edges to distinguish.
#[derive(Debug, Clone)]
pub struct CFGEdge;

/// CFG Builder
pub struct CFGBuilder;

impl CFGBuilder {
    pub fn new() -> Self {
        Self
    }

    /// Build CFG from a function definition
    pub fn build_cfg(&mut self, function: &FunctionDefinition) -> ControlFlowGraph {
        let mut graph: DiGraph<CFGNode, CFGEdge> = DiGraph::new();

        // Create entry node
        let entry = graph.add_node(CFGNode {
            node_type: CFGNodeType::Entry,
            statements: vec![],
        });

        let mut current = entry;

        // Process function body
        if let Some(body) = &function.body {
            current = self.process_statements(
                &mut graph,
                &body.statements,
                current,
                &body.declared_locals,
            );
        }

        // Create exit node if needed
        if graph[current].node_type != CFGNodeType::Exit {
            let exit = graph.add_node(CFGNode {
                node_type: CFGNodeType::Exit,
                statements: vec![],
            });
            graph.add_edge(current, exit, CFGEdge);
        }

        ControlFlowGraph { graph }
    }

    /// Append the (flat) statement list to the graph as a chain of nodes.
    fn process_statements(
        &mut self,
        graph: &mut DiGraph<CFGNode, CFGEdge>,
        statements: &[Statement],
        mut current: NodeIndex,
        locals: &HashSet<String>,
    ) -> NodeIndex {
        let mut current_block_stmts = Vec::new();

        for stmt in statements {
            let stmt_info = self.analyze_statement(stmt, locals);

            match stmt {
                Statement::Return { .. } => {
                    current_block_stmts.push(stmt_info);

                    // Create exit node
                    let exit_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::Exit,
                        statements: current_block_stmts.clone(),
                    });
                    graph.add_edge(current, exit_node, CFGEdge);
                    current_block_stmts.clear();
                    current = exit_node;
                }

                Statement::Require { .. } => {
                    current_block_stmts.push(stmt_info.clone());

                    // Create require node
                    let req_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::Require,
                        statements: vec![stmt_info],
                    });

                    if !current_block_stmts.is_empty() {
                        let block_node = graph.add_node(CFGNode {
                            node_type: CFGNodeType::BasicBlock,
                            statements: current_block_stmts[..current_block_stmts.len() - 1]
                                .to_vec(),
                        });
                        graph.add_edge(current, block_node, CFGEdge);
                        current = block_node;
                        current_block_stmts.clear();
                    }

                    graph.add_edge(current, req_node, CFGEdge);
                    current = req_node;
                }

                Statement::Revert { .. } => {
                    let revert_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::Revert,
                        statements: vec![stmt_info],
                    });

                    if !current_block_stmts.is_empty() {
                        let block_node = graph.add_node(CFGNode {
                            node_type: CFGNodeType::BasicBlock,
                            statements: current_block_stmts.clone(),
                        });
                        graph.add_edge(current, block_node, CFGEdge);
                        current = block_node;
                        current_block_stmts.clear();
                    }

                    graph.add_edge(current, revert_node, CFGEdge);
                }

                Statement::ExternalCall { .. } => {
                    current_block_stmts.push(stmt_info.clone());

                    let call_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::ExternalCall,
                        statements: vec![stmt_info],
                    });

                    if current_block_stmts.len() > 1 {
                        let block_node = graph.add_node(CFGNode {
                            node_type: CFGNodeType::BasicBlock,
                            statements: current_block_stmts[..current_block_stmts.len() - 1]
                                .to_vec(),
                        });
                        graph.add_edge(current, block_node, CFGEdge);
                        current = block_node;
                    }
                    current_block_stmts.clear();

                    graph.add_edge(current, call_node, CFGEdge);
                    current = call_node;
                }

                Statement::Assembly { .. } => {
                    let asm_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::Assembly,
                        statements: vec![stmt_info],
                    });

                    if !current_block_stmts.is_empty() {
                        let block_node = graph.add_node(CFGNode {
                            node_type: CFGNodeType::BasicBlock,
                            statements: current_block_stmts.clone(),
                        });
                        graph.add_edge(current, block_node, CFGEdge);
                        current = block_node;
                        current_block_stmts.clear();
                    }

                    graph.add_edge(current, asm_node, CFGEdge);
                    current = asm_node;
                }

                Statement::UncheckedBlock { .. } => {
                    let unchecked_node = graph.add_node(CFGNode {
                        node_type: CFGNodeType::UncheckedBlock,
                        statements: vec![stmt_info],
                    });

                    if !current_block_stmts.is_empty() {
                        let block_node = graph.add_node(CFGNode {
                            node_type: CFGNodeType::BasicBlock,
                            statements: current_block_stmts.clone(),
                        });
                        graph.add_edge(current, block_node, CFGEdge);
                        current = block_node;
                        current_block_stmts.clear();
                    }

                    graph.add_edge(current, unchecked_node, CFGEdge);
                    current = unchecked_node;
                }

                _ => {
                    current_block_stmts.push(stmt_info);
                }
            }
        }

        // Flush remaining statements
        if !current_block_stmts.is_empty() {
            let block_node = graph.add_node(CFGNode {
                node_type: CFGNodeType::BasicBlock,
                statements: current_block_stmts,
            });
            graph.add_edge(current, block_node, CFGEdge);
            current = block_node;
        }

        current
    }

    fn analyze_statement(&self, stmt: &Statement, locals: &HashSet<String>) -> StatementInfo {
        match stmt {
            Statement::Assignment {
                target,
                declares_local,
                line,
                ..
            } => StatementInfo {
                line: *line,
                // A local declaration is not a state write. Counting it as one turned the
                // `uint256 amount = ...` line that follows every low-level call into a
                // "CFG-Confirmed: State Change After External Call".
                writes: if *declares_local || locals.contains(target) {
                    vec![]
                } else {
                    vec![target.clone()]
                },
                calls: vec![],
            },
            Statement::ExternalCall { function, line, .. } => StatementInfo {
                line: *line,
                // `.transfer(..)` and `.send(..)` forward a 2,300-gas stipend: the callee
                // cannot make a call of its own, so it cannot re-enter. Only `call` and
                // `delegatecall` (which forward all remaining gas) hand control away.
                // Counting the stipend forms made every `payable(x).transfer(v); v = 0;`
                // -- the pattern the CEI advice itself recommends -- a confirmed violation.
                calls: vec![CallInfo {
                    is_external: matches!(function.as_str(), "call" | "delegatecall"),
                }],
                writes: vec![],
            },
            Statement::Return { line }
            | Statement::Require { line, .. }
            | Statement::Revert { line }
            | Statement::Emit { line }
            | Statement::Assembly { line, .. }
            | Statement::UncheckedBlock { line, .. }
            | Statement::Expression { line } => StatementInfo {
                line: *line,
                writes: vec![],
                calls: vec![],
            },
        }
    }
}

impl ControlFlowGraph {
    /// Find external calls that are followed by a state write.
    ///
    /// For every statement holding an external call, report each later-line write
    /// that is reachable from it. Because the graph is a chain (see the module
    /// docs), "reachable" degenerates to "occurs after in source order", so this is
    /// effectively a linear scan of the function.
    pub fn find_reentrancy_patterns(&self) -> Vec<(usize, usize)> {
        // ONE finding per external call: the first state write reachable after it.
        //
        // This used to emit the full cross product of (call, later write) pairs, so a
        // function with 30 calls and 30 writes produced ~900 findings, each of which then
        // went through an O(V^2) de-duplication pass. A 26 KB file took 28 s and 214 MB;
        // an 80 KB one never finished. The extra pairs carried no information either: the
        // fix for all of them is the same reordering of the same call.
        let mut patterns: Vec<(usize, usize)> = Vec::new();
        let mut seen_call_lines = HashSet::new();

        let mut call_sites: Vec<(NodeIndex, usize)> = Vec::new();
        for node in self.graph.node_indices() {
            for stmt in &self.graph[node].statements {
                if stmt.calls.iter().any(|call| call.is_external) {
                    call_sites.push((node, stmt.line));
                }
            }
        }
        call_sites.sort_by_key(|&(_, line)| line);

        for (node, call_line) in call_sites {
            if !seen_call_lines.insert(call_line) {
                continue;
            }
            if let Some(write_line) = self.first_write_after(node, call_line) {
                patterns.push((call_line, write_line));
            }
        }

        patterns
    }

    /// Lowest write line strictly after `call_line` among the nodes reachable from `from`.
    /// One iterative DFS per call site, with a flat visited vector rather than a
    /// per-(call, write) `path_exists` query.
    fn first_write_after(&self, from: NodeIndex, call_line: usize) -> Option<usize> {
        let mut visited = vec![false; self.graph.node_bound()];
        let mut stack = vec![from];
        let mut best: Option<usize> = None;
        while let Some(node) = stack.pop() {
            let at = node.index();
            if at >= visited.len() || visited[at] {
                continue;
            }
            visited[at] = true;
            for stmt in &self.graph[node].statements {
                if !stmt.writes.is_empty() && stmt.line > call_line {
                    best = Some(best.map_or(stmt.line, |b: usize| b.min(stmt.line)));
                }
            }
            stack.extend(self.graph.neighbors_directed(node, Direction::Outgoing));
        }
        best
    }
}

impl Default for CFGBuilder {
    fn default() -> Self {
        Self::new()
    }
}
