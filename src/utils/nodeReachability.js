/**
 * How a node can be reached right now. Derived on read; the stored `status`
 * keeps its meaning and is never changed by it.
 */

const { isServerlessNode } = require('./nodeTypes');

/**
 * @param {Object} node - HyNode with type, status and agentStatus
 * @param {Set<string>} liveBridges - see cascadeService.liveBridgeIds
 * @returns {'direct'|'cascade'|'none'|null} direct: the panel gets an answer from
 *          the node; cascade: it does not, but the node serves an online cascade
 *          link; null: the node type has no server to reach
 */
function nodeReachability(node, liveBridges) {
    if (!node || isServerlessNode(node)) return null;
    if (node.status === 'online' || node.agentStatus === 'online') return 'direct';
    return liveBridges.has(String(node._id)) ? 'cascade' : 'none';
}

module.exports = { nodeReachability };
