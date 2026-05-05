<?php
define( 'MESSAGE_SIZE_LIMIT', 10 * 1024 * 1024 );
define( 'RETRY_INTERVAL', 3 * 60 * 60 );
define( 'RESERVED_USERNAMES', [ 'system' ] );
define( 'VALIDATION-USERNAME', '/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/' );


function IsValidUsername( $localpart ) {
	return ( !in_array( $localpart, constant( 'RESERVED_USERNAMES' ) ) && preg_match( constant( 'VALIDATION-USERNAME' ), $localpart ) );
}

function IsValidAddress( $address ) {
	$returnValue = false;
	if( false !== strpos( $address, '@' ) ) {
		$localpart = substr( $address, 0, strpos( $address, '@' ) );
		$serverBase = substr( $address, strpos( $address, '@' ) + 1 );
		$host = ( false !== strpos( $serverBase, '/' ) )
		? substr( $serverBase, 0, strpos( $serverBase, '/' ) )
		: $serverBase;
		$url = 'https://' . $serverBase;
		$parsed = parse_url( $url );
		if( IsValidUsername( $localpart )
			&& $host === strtolower( $host )
			&& false !== $parsed
			&& isset( $parsed['host'] )
			&& !isset( $parsed['query'] )
			&& !isset( $parsed['fragment'] )
			&& false !== filter_var( $url, FILTER_VALIDATE_URL )
		) {
			$returnValue = true;
		}
	}
	return $returnValue;
}

function IsValidUUID( $id ) {
	return ( 1 === preg_match( '/^[0-9a-f]{8}-[0-9a-f]{4}-[67][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/', $id ) );
}

function QueryCache( $key ) {
	if( !isset( $GLOBALS['cache'][ $key ] ) ) {
		$query = null;
		switch( $key ) {
			case 'lastAttemptUpdate': {
				$query = '
					UPDATE outgoing
					SET lastAttempt = :now
					WHERE messageId = :messageId AND address = :address
				';
				break;
			}
			case 'outgoingDelete': {
				$query = '
					DELETE FROM outgoing
					WHERE messageId = :messageId AND address = :address
				';
				break;
			}
			case 'userCheck': {
				$query = '
					SELECT 1
					FROM users
					WHERE address = :address
				';
				break;
			}
			case 'recipientCheck': {
				$query = '
					SELECT 1
					FROM messageRecipients
					WHERE address = :address AND messageId = :messageId
				';
				break;
			}
			case 'recipientInsert': {
				$query = '
					INSERT INTO messageRecipients
						( messageId, address, date )
					VALUES
						( :messageId, :address, :date )
				';
				break;
			}
			case 'outgoingCheck': {
				$query = '
					SELECT 1
					FROM outgoing
					WHERE messageId = :messageId AND address = :address
				';
				break;
			}
			case 'outgoingInsert': {
				$query = '
					INSERT INTO outgoing
						( messageId, address, secret )
					VALUES
						( :messageId, :address, :secret )
				';
				break;
			}
			case 'messageCheck': {
				$query = '
					SELECT 1
					FROM messages
					WHERE messageId = :messageId
				';
				break;
			}
			case 'addressInsert': {
				$query = '
					INSERT INTO messageAddresses
						( messageId, address, type )
					VALUES
						( :messageId, :address, :type )
				';
				break;
			}
			case 'addressByMessageId': {
				$query = '
					SELECT address, type
					FROM   messageAddresses
					WHERE  messageId = :messageId
				';
				break;
			}
			case 'attachmentByMessageId': {
				$query = '
					SELECT at.filename, at.content
					FROM   messageAttachments ma
					JOIN   attachments at ON at.hash = ma.attachmentHash
					WHERE ma.messageId = :messageId
				';
				break;
			}
			case 'metadataInsert': {
				$query = '
					INSERT INTO messageMetadata
						( messageId, name, value )
					VALUES
						( :messageId, :name, :value )
				';
				break;
			}
			case 'metadataByMessageId': {
				$query = '
					SELECT name, value
					FROM   messageMetadata
					WHERE  messageId = :messageId
				';
				break;
			}
			case 'logIncomingCheck': {
				$query = '
					SELECT 1
					FROM   logIncoming
					WHERE  messageId = :messageId AND recipient = :recipient
				';
				break;
			}
			case 'logIncomingInsert': {
				$query = '
					INSERT INTO logIncoming ( messageId, recipient )
					VALUES ( :messageId, :recipient )
				';
				break;
			}
			case 'logIncomingCleanup': {
				$query = '
					DELETE FROM logIncoming
					WHERE  receivedAt < :cutoff
				';
				break;
			}
			case 'addressOrphanDelete': {
				$query = '
					DELETE FROM messageAddresses
					WHERE messageId NOT IN ( SELECT messageId FROM messages )
				';
				break;
			}
			case 'attachmentOrphanDelete': {
				$query = '
					DELETE FROM attachments
					WHERE hash NOT IN ( SELECT attachmentHash FROM messageAttachments )
				';
				break;
			}
			case 'messageOrphanDelete': {
				$query = '
					DELETE FROM messages
					WHERE messageId NOT IN ( SELECT messageId FROM messageRecipients )
					AND messageId NOT IN ( SELECT messageId FROM outgoing )
				';
				break;
			}
			case 'outgoingCount': {
				$query = '
					SELECT COUNT(*) AS count FROM outgoing
					WHERE lastAttempt IS NULL
					OR :threshold >= lastAttempt
				';
				break;
			}
			case 'outgoingLastAttemptUpdate': {
				$query = '
					UPDATE outgoing
					SET lastAttempt = :now
					WHERE lastAttempt IS NULL OR :threshold >= lastAttempt
					ORDER BY lastAttempt ASC
					LIMIT 1
				';
				break;
			}
			case 'outgoingLastAttemptedOn': {
				$query = '
					SELECT o.messageId, o.secret, o.address AS recipient,
					       m.sender, m.date, m.subject, m.content,
					       md.value AS thread
					FROM   outgoing o
					JOIN   messages m ON m.messageId = o.messageId
					LEFT JOIN messageMetadata md
					       ON md.messageId = m.messageId AND md.name = "thread"
					WHERE  o.lastAttempt = :now
				';
				break;
			}
			case 'deliverQuery': {
				$query = '
					SELECT o.secret, m.sender, m.date AS messageDate, m.subject, m.content
					FROM   outgoing o
					JOIN   messages m ON m.messageId = o.messageId
					WHERE  o.messageId = :messageId AND o.address = :recipient
				';
				break;
			}
			case 'tokenByPublicId': {
				$query = '
					SELECT secret, address
					FROM   tokens
					WHERE  publicId = :id
					AND    ( expireAt IS NULL OR expireAt > CURRENT_TIMESTAMP )
				';
				break;
			}
			case 'messageInsert': {
				$query = '
					INSERT INTO messages ( messageId, sender, date, subject, content )
					VALUES ( :messageId, :sender, :date, :subject, :content )
				';
				break;
			}
			case 'attachmentCheck': {
				$query = '
					SELECT 1
					FROM   attachments
					WHERE  hash = :hash
				';
				break;
			}
			case 'attachmentInsert': {
				$query = '
					INSERT INTO attachments ( hash, filename, content )
					VALUES ( :hash, :filename, :content )
				';
				break;
			}
			case 'messageAttachmentInsert': {
				$query = '
					INSERT INTO messageAttachments ( messageId, attachmentHash )
					VALUES ( :messageId, :hash )
				';
				break;
			}
		}
		if( !is_null( $query ) ) {
			$GLOBALS['cache'][ $key ] = $GLOBALS['pdo']->prepare( $query );
		}
	}
	return $GLOBALS['cache'][ $key ];
}

function GarbageCollect() {
	QueryCache( 'addressOrphanDelete' )->execute();
	QueryCache( 'attachmentOrphanDelete' )->execute();
	QueryCache( 'messageOrphanDelete' )->execute();
}

function RecipientAdd( $messageId, $recipient ) {
	$returnValue = true;
	$statement = QueryCache( 'recipientCheck' );
	$params = array(
		':messageId' => $messageId,
		':address' => $recipient
	);
	$statement->execute( $params );
	if( empty( $statement->fetchAll() ) ) {
		$params[':date'] = date( 'c' );
		$returnValue = QueryCache( 'recipientInsert' )->execute( $params );
	}
	return $returnValue;
}

function OutgoingAdd( $messageId, $address ) {
	$returnValue = true;
	$statement = QueryCache( 'outgoingCheck' );
	$params = array(
		':messageId' => $messageId,
		':address' => $address
	);
	$statement->execute( $params );
	if( empty( $statement->fetchAll() ) ) {
		$params[':secret'] = random_bytes( 16 );
		$returnValue = QueryCache( 'outgoingInsert' )->execute( $params );
	}
	return $returnValue;
}


function Bounce( $user, $type, $messageId, $thread, $subject, $date, $recipient ) {
	$message = 'Delivery to `' . $recipient . '` failed due to an unknown error.';
	switch( $type ) {
		case 'giveup': {
			$message = 'Delivery to `' . $recipient . '` failed after 7 days.';
			break;
		}
		case 'size': {
			$message = 'Delivery to `' . $recipient . '` is rejected because it is too big.';
			break;
		}
		case 'attachment': {
			$message = 'Delivery to `' . $recipient . '` with attachment is not allowed.';
			break;
		}
		case 'user': {
			$message = 'Delivery failed: User `' . $recipient . '` does not exist.';
			break;
		}
		case 'outgoing': {
			$message = 'Delivery failed: Unable to enqueue message for `' . $recipient . '`.';
			break;
		}
		case 'version': {
			$message = 'Delivery to `' . $recipient . '` failed: no compatible protocol version.';
			break;
		}
	}
	$message .= "\n" .
	'Original message:' . "\n" .
	'Subject: ' . $subject . "\n" .
	'Date: ' . $date;

	return SaveMessage(
		$user,
		GenerateUUIDv6(),
		date( 'c' ),
		'SYSTEM@' . $GLOBALS['serverAddress'],
		array( $user ),
		array(),
		array(
			'format' => 'text/plain',
			'reply' => $messageId,
			'thread' => $thread,
		),
		'Delivery Failed: ' . $messageId,
		$message,
		array()
	);
}

function BounceAndDelete( $user, $type, $messageId, $thread, $subject, $date, $recipient ) {
	Bounce( $user, $type, $messageId, $thread, $subject, $date, $recipient );
	QueryCache( 'outgoingDelete' )->execute(
		array(
			':messageId' => $messageId,
			':address' => $recipient
		)
	);
}

function ParseMultipart( $body, $boundary ) {
	$returnValue = array();
	$delimiter = '--' . $boundary;
	$delimiterLength = strlen( $delimiter );
	$bodyLength = strlen( $body );

	$start = strpos( $body, $delimiter );
	if( false !== $start ) {
		$start += $delimiterLength;
		$next = strpos( $body, $delimiter, $start );
		while( ( false !== $next ) && ( $start < $bodyLength ) ) {
			$partStart = $start + 2;
			$partEnd = $next - 2;
			if( $partEnd > $partStart ) {
				$split = strpos( $body, "\r\n\r\n", $partStart );
				if( ( false !== $split ) && ( $split < $partEnd ) ) {
					$headers = substr( $body, $partStart, $split - $partStart );
					if( !empty( $headers ) ) {
						if( preg_match( '#^Content-Type:\s*application/json\b#im', $headers ) ) {
							$returnValue['data'] = json_decode( substr( $body, $split + 4, $partEnd - ( $split + 4 ) ), true );
						} else if( preg_match( '/^Content-Disposition:\s*attachment.*\bfilename="([^"]+)"/mi', $headers, $match ) ) {
							if( !isset( $returnValue['attachments'] ) ) {
								$returnValue['attachments'] = array();
							}
							$returnValue['attachments'][] = array(
								'filename' => $match[1],
								'content' => substr( $body, $split + 4, $partEnd - ( $split + 4 ) )
							);
						}
					}
				}
			}
			$start = $next + $delimiterLength;
			$next = strpos( $body, $delimiter, $start );
		}
	}
	return $returnValue;
}

function Version() {
	$type = isset( $_GET['type'] ) ? $_GET['type'] : 'receive';

	$body = array(
		'attachments' => true,
		'messageBodyFormats' => array( 'multipart/mixed' ),
		'messageSizeLimit' => MESSAGE_SIZE_LIMIT,
		'protocols' => array( '1.0' ),
	);
	if( 'send' == $type ) {
		$body['authentication'] = array( 'token' );
		$body['hashing'] = array( 'sha3-256', 'sha-512' );
	}
	return array(
		'status' => 200,
		'type' => 'json',
		'data' => $body,
	);
}

function Incoming( $body ) {
	$returnValue = array( 'status' => 400, 'type' => 'json', 'data' => array( 'error' => 'Bad request' ) );

	$json = json_decode( $body, true );
	if( strlen( $body ) <= constant( 'MESSAGE_SIZE_LIMIT' ) ) {
		if( !( empty( $json['from'] )
			|| empty( $json['recipient'] )
			|| empty( $json['messageId'] )
			|| empty( $json['secret'] ) )
	) {
		if( IsValidAddress( $json['from'] ) && IsValidAddress( $json['recipient'] ) ) {
			if( IsValidUUID( $json['messageId'] ) ) {
				$statement = QueryCache( 'logIncomingCheck' );
				$params = array(
					':messageId' => $json['messageId'],
					':recipient' => $json['recipient']
				);
				$statement->execute( $params );
				if( empty( $statement->fetchAll() ) ) {
					$statement = QueryCache( 'userCheck' );
					$statement->execute( array( ':address' => $json['recipient'] ) );
					if( !empty( $statement->fetchAll() ) ) {
						if( !preg_match( '/[+\/=]/', $json['secret'] ) ) {
							$senderBase = substr( $json['from'], strpos( $json['from'], '@' ) + 1 );
							$deliverUrl = 'https://' . $senderBase . '/wmtp/?action=deliver'
							. '&messageId=' . $json['messageId']
							. '&secret=' . $json['secret']
							. '&recipient=' . rawurlencode( $json['recipient'] );

							$httpResponse = call_user_func( $GLOBALS['http'], 'GET', $deliverUrl );
							if( !empty( $httpResponse['body'] ) && ( 200 === $httpResponse['status'] ) ) {
								preg_match( '/boundary=([^\s;]+)/i', $httpResponse['headers'], $m );
								if( !empty( $m[1] ) ) {
									$boundary = $m[1];
									$parsed = ParseMultipart( $httpResponse['body'], $boundary );
									if( $parsed ) {
										$data = $parsed['data'];
										$attachments = isset( $parsed['attachments'] ) ? $parsed['attachments'] : array();

										$filenames = array_column( $attachments, 'filename' );

										if( count( $filenames ) === count( array_unique( $filenames ) ) ) {
											$hasContent = ( !empty( $data['subject'] ) || !empty( $data['content'] ) || !empty( $attachments ) );
											if( $hasContent ) {
												$totalSize = strlen( json_encode( $data ) );
												foreach( $attachments as $attachment ) {
													$totalSize += strlen( $attachment['content'] );
												}
												if( $totalSize <= constant( 'MESSAGE_SIZE_LIMIT' ) ) {
													$sender = isset( $data['from'] ) ? $data['from'] : $json['from'];
													$messageDate = isset( $data['messageDate'] ) ? $data['messageDate'] : date( 'c' );
													$subject = isset( $data['subject'] ) ? $data['subject'] : null;
													$content = isset( $data['content'] ) ? $data['content'] : null;
													if( !isset( $data['to'] ) ) {
														$data['to'] = array();
													}
													if( !isset( $data['cc'] ) ) {
														$data['cc'] = array();
													}

													SaveMessage(
														$json['recipient'],
														$json['messageId'],
														$messageDate,
														$sender,
														$data['to'],
														$data['cc'],
														isset( $data['metadata'] ) ? $data['metadata'] : array(),
														$subject,
														$content,
														$attachments
													);
													QueryCache( 'logIncomingInsert' )->execute(
														array(
															':messageId' => $json['messageId'],
															':recipient' => $json['recipient']
														)
													);
													$returnValue['status'] = 200;
													$returnValue['data'] = 'Message delivered successfully.';
												} else {
													$returnValue['status'] = 502;
													$returnValue['data'] = 'Message from sender exceeds size limit';
												}
											} else {
												$returnValue['status'] = 502;
												$returnValue['data'] = 'Invalid message format: no content.';
											}
										} else {
											$returnValue['status'] = 400;
											$returnValue['data'] = 'Bad Request: duplicate attachment filenames are not allowed.';
										}
									} else {
										$returnValue['status'] = 502;
										$returnValue['data'] = 'Invalid multipart response from sender.';
									}
								} else {
									$returnValue['status'] = 502;
									$returnValue['data'] = 'Invalid multipart response from sender.';
								}
							} else {
								$returnValue['status'] = 502;
								$returnValue['data'] = 'Failed to retrieve message from sender.';
							}
						}
					} else {
						$returnValue['status'] = 404;
						$returnValue['data'] = 'User not found.';
					}
				} else {
					$returnValue['status'] = 200;
					$returnValue['data'] = 'Message delivered successfully.';
				}
			}
		}
	}
	} else {
		$returnValue = array( 'status' => 413, 'type' => 'json', 'data' => array( 'error' => 'Message too large' ) );
	}

	return $returnValue;
}

function Deliver( $messageId, $secret, $recipient ) {
	$returnValue = array( 'status' => 400, 'type' => 'json', 'data' => array( 'error' => 'Bad request' ) );
	if( !is_null( $messageId ) && !is_null( $secret ) && !is_null( $recipient ) ) {
		if( IsValidUUID( $messageId ) ) {
			if( !preg_match( '/[+\/=]/', $secret ) ) {
				$stmt = QueryCache( 'deliverQuery' );
				$stmt->execute( array( ':messageId' => $messageId, ':recipient' => $recipient ) );
				$row = $stmt->fetch( PDO::FETCH_ASSOC );

				if( $row ) {
					$secretDecoded = base64_decode( strtr( $secret, '-_', '+/' ) . str_repeat( '=', ( 4 - strlen( $secret ) % 4 ) % 4 ), true );
					if( ( false !== $secretDecoded ) && hash_equals( $row['secret'], $secretDecoded ) ) {
						$params = array( ':messageId' => $messageId );
						$statement = QueryCache( 'addressByMessageId' );
						$statement->execute( $params );
						$addresses = $statement->fetchAll( PDO::FETCH_ASSOC );

						$to = array();
						$cc = array();
						foreach( $addresses as $addr ) {
							switch( $addr['type'] ) {
								case 'to': {
									$to[] = $addr['address'];
									break;
								}
								case 'cc': {
									$cc[] = $addr['address'];
									break;
								}
							}
						}

						$statement = QueryCache( 'attachmentByMessageId' );
						$statement->execute( $params );
						$attachments = $statement->fetchAll( PDO::FETCH_ASSOC );

						$data = array(
							'content' => $row['content'],
							'from' => $row['sender'],
							'messageDate' => $row['messageDate'],
							'messageId' => $messageId,
							'recipient' => $recipient,
							'subject' => $row['subject'],
						);
						if( !empty( $to ) ) {
							$data['to'] = $to;
						}
						if( !empty( $cc ) ) {
							$data['cc'] = $cc;
						}
						$statement = QueryCache( 'metadataByMessageId' );
						$statement->execute( $params );
						$metadata = $statement->fetchAll( PDO::FETCH_ASSOC );
						if( !empty( $metadata ) ) {
							$data['metadata'] = array();
							foreach( $metadata as $row ) {
								$data['metadata'][ $row['name'] ] = $row['value'];
							}
						}

						$returnValue = array(
							'type' => 'multipart/mixed',
							'contentType' => 'multipart/mixed',
							'data' => $data,
							'attachments' => $attachments,
							'status' => 200,
						);
					} else {
						$returnValue = array( 'status' => 403 );
					}
				} else {
					$returnValue = array( 'status' => 404 );
				}
			} else {
				$returnValue = array( 'status' => 403 );
			}
		}
	}
	return $returnValue;
}

function Cron() {
	$returnValue = array( 'status' => 200, 'type' => 'json', 'data' => array( 'pending' => 0 ) );

	// Purge old dedup log
	$cutoff = date( 'c', strtotime( '-7 days' ) );
	QueryCache( 'logIncomingCleanup' )->execute( array( ':cutoff' => $cutoff ) );

	$intervalUs = RETRY_INTERVAL * 1000000;

	// Count eligible outgoing rows
	$now = microtime( true ) * 1000000;
	$threshold = $now - $intervalUs;
	$countRows = QueryCache( 'outgoingCount' );
	$countRows->bindValue( ':threshold', sprintf( '%.0f', $threshold ), PDO::PARAM_STR );
	$countRows->execute();
	$count = (int) $countRows->fetch( PDO::FETCH_ASSOC )['count'];

	if( 0 < $count ) {
		$lastAttemptUpdate = QueryCache( 'outgoingLastAttemptUpdate' );
		$lastAttemptUpdate->bindValue( ':now',       sprintf( '%.0f', $now ),        PDO::PARAM_STR );
		$lastAttemptUpdate->bindValue( ':threshold', sprintf( '%.0f', $threshold ), PDO::PARAM_STR );
		$lastAttemptUpdate->execute();
		$count = $lastAttemptUpdate->rowCount();

		if( 0 < $count ) {
			// SELECT the claimed row back by lastAttempt stamp
			$lastUpdated = QueryCache( 'outgoingLastAttemptedOn' );
			$lastUpdated->bindValue( ':now', sprintf( '%.0f', $now ), PDO::PARAM_STR );
			$lastUpdated->execute();
			$message = $lastUpdated->fetch( PDO::FETCH_ASSOC );

			if( $message ) {
				$thread = isset( $message['thread'] ) ? $message['thread'] : $message['messageId'];

				if( 7 * 24 * 3600 > time() - strtotime( $message['date'] ) ) {
					$messageSize = strlen( $message['content'] ?? '' );
					$attachmentStmt = QueryCache( 'attachmentByMessageId' );
					$attachmentStmt->execute( array( ':messageId' => $message['messageId'] ) );
					$hasAttachments = false;
					foreach( $attachmentStmt->fetchAll( PDO::FETCH_ASSOC ) as $attachment ) {
						$messageSize += strlen( $attachment['content'] );
						$hasAttachments = true;
					}

					$recipientBase = substr( $message['recipient'], strpos( $message['recipient'], '@' ) + 1 );
					$baseUrl = 'https://' . $recipientBase . '/wmtp/';
					$versionResponse = call_user_func( $GLOBALS['http'], 'GET', $baseUrl . '?action=version' );

					if( isset( $versionResponse['status'] ) && ( 200 === $versionResponse['status'] ) ) {
						$versionBody = json_decode( $versionResponse['body'], true );
						$formats = isset( $versionBody['messageBodyFormats'] ) ? $versionBody['messageBodyFormats'] : array();
						$sizeLimit = isset( $versionBody['messageSizeLimit'] ) ? (int) $versionBody['messageSizeLimit'] : 10485760;
						$protocols = isset( $versionBody['protocols'] ) ? $versionBody['protocols'] : array();

						if( in_array( '1.0', $protocols ) ) {
							if( $messageSize <= $sizeLimit ) {
								$supportsAttachments = ( isset( $versionBody['attachments'] ) && $versionBody['attachments'] );
								if( !$hasAttachments || ( $supportsAttachments && in_array( 'multipart/mixed', $formats ) ) ) {
									$incomingBody = json_encode( array(
										'from' => $message['sender'],
										'messageId' => $message['messageId'],
										'recipient' => $message['recipient'],
										'secret' => rtrim( strtr( base64_encode( $message['secret'] ), '+/', '-_' ), '=' ),
									) );
									$incomingResponse = call_user_func( $GLOBALS['http'], 'POST',
										$baseUrl . '?action=incoming', $incomingBody,
										array( 'Content-Type: application/json' )
									);
									if( $incomingResponse && ( 200 === $incomingResponse['status'] ) ) {
										QueryCache( 'outgoingDelete' )->execute( array(
											':messageId' => $message['messageId'],
											':address' => $message['recipient']
										) );
									} else {
										if( $incomingResponse && ( 429 === $incomingResponse['status'] ) ) {
											if( preg_match( '/^Retry-After:\s*(.+)$/mi', $incomingResponse['headers'], $raMatch ) ) {
												$retryAfter = trim( $raMatch[1] );
												if( !is_numeric( $retryAfter ) ) {
													$retryAfter = strtotime( $retryAfter );
												}
												$retryAfter = (int) $retryAfter;
												// raValue in seconds -> convert to microseconds
												$lastAttempt = $now + 1000000 * max( 0, ( $retryAfter - RETRY_INTERVAL ) );
												$lastAttemptUpdate = QueryCache( 'lastAttemptUpdate' );
												$lastAttemptUpdate->bindValue( ':now', sprintf( '%.0f', $lastAttempt ), PDO::PARAM_STR );
												$lastAttemptUpdate->bindValue( ':messageId', $message['messageId'] );
												$lastAttemptUpdate->bindValue( ':address', $message['recipient'] );
												$lastAttemptUpdate->execute();
											}
										}
									}
								} else {
									BounceAndDelete(
										$message['sender'], 'attachment',
										$message['messageId'], $thread,
										$message['subject'], $message['date'], $message['recipient']
									);
								}
							} else {
								BounceAndDelete(
									$message['sender'], 'size',
									$message['messageId'], $thread,
									$message['subject'], $message['date'], $message['recipient']
								);
							}
						} else {
							BounceAndDelete(
								$message['sender'], 'version',
								$message['messageId'], $thread,
								$message['subject'], $message['date'], $message['recipient']
							);
						}
					}
				} else {
					BounceAndDelete(
						$message['sender'], 'giveup',
						$message['messageId'], $thread,
						$message['subject'], $message['date'], $message['recipient']
					);
				}
			}
		}
		$returnValue = array(
			'status' => 302,
			'type' => 'redirect',
			'location' => '?action=cron'
		);
	} else {
		GarbageCollect();
	}

	return $returnValue;
}

function VerifySignature( $tokenSecret, $data, $attachments, $hashes = array() ) {
	$msgFields = $data;
	unset( $msgFields['authentication'] );

	$phpHash = ( 'sha-512' == $data['authentication']['hash'] ) ? 'sha512' : 'sha3-256';

	$attachmentSigs = array();
	foreach( $attachments as $a ) {
		$attachmentSigs[] = array(
			'hash' => isset( $hashes[ $a['filename'] ] ) ? $hashes[ $a['filename'] ] : hash( $phpHash, $a['content'] ),
			'name' => $a['filename'],
		);
	}
	usort(
		$attachmentSigs, function ( $a, $b ) {
			return strcmp( $a['name'], $b['name'] );
		}
	);
	ksort( $msgFields );
	$msgFields['attachments'] = $attachmentSigs;
	$signingString = json_encode(
		array(
			'message' => $msgFields,
			'timestamp' => $data['authentication']['timestamp']
		)
	);

	$expected = hash_hmac( $phpHash, $signingString, $tokenSecret );

	return hash_equals( $expected, $data['authentication']['signature'] );
}

function Send( $contentType, $rawBody ) {
	$returnValue = array( 'status' => 400, 'type' => 'json', 'data' => array( 'error' => 'Bad request' ) );

	if( preg_match( '/boundary=([^\s;]+)/i', $contentType, $m ) ) {
		if( strlen( $rawBody ) <= constant( 'MESSAGE_SIZE_LIMIT' ) ) {
			$parsed = ParseMultipart( $rawBody, $m[1] );
			if( $parsed ) {
				$data = $parsed['data'];
				$attachments = isset( $parsed['attachments'] ) ? $parsed['attachments'] : array();
				$filenames = array_column( $attachments, 'filename' );
				if( count( $filenames ) === count( array_unique( $filenames ) ) ) {
					if( isset( $data['messageId'] ) && IsValidUUID( $data['messageId'] ) && isset( $data['from'] ) && isset( $data['to'] ) && isset( $data['authentication'] ) ) {
						if( isset( $data['authentication']['method'] )
							&& ( 'token' === $data['authentication']['method'] )
							&& isset( $data['authentication']['id'] )
							&& isset( $data['authentication']['signature'] )
							&& isset( $data['authentication']['hash'] )
							&& isset( $data['authentication']['timestamp'] )
						) {
							$subject = isset( $data['subject'] ) ? $data['subject'] : null;
							$content = isset( $data['content'] ) ? $data['content'] : null;
							if( $subject || $content || !empty( $attachments ) ) {
								$statement = QueryCache( 'userCheck' );
								$statement->execute( array( ':address' => $data['from'] ) );
								if( !empty( $statement->fetchAll() ) ) {
									$stmt = QueryCache( 'tokenByPublicId' );
									$stmt->execute( array( ':id' => $data['authentication']['id'] ) );
									$tokenRow = $stmt->fetch( PDO::FETCH_ASSOC );
									if( $tokenRow && ( $tokenRow['address'] === $data['from'] ) ) {
										if( abs( time() - $data['authentication']['timestamp'] ) <= 60 ) {
											$hashes = array();
											if( 'sha-512' === $data['authentication']['hash'] ) {
												foreach( $attachments as $a ) {
													$hashes[ $a['filename'] ] = hash( 'sha512', $a['content'] );
												}
											}
											if( VerifySignature(
												$tokenRow['secret'],
												$data,
												$attachments,
												$hashes
											)
											) {
												$sender = $data['from'];
												if( !isset( $data['to'] ) ) {
													$data['to'] = array();
												}
												if( !isset( $data['cc'] ) ) {
													$data['cc'] = array();
												}
												if( !isset( $data['bcc'] ) ) {
													$data['bcc'] = array();
												}
												$subject = isset( $data['subject'] ) ? $data['subject'] : null;
												$content = isset( $data['content'] ) ? $data['content'] : null;

												SaveMessage(
													$data['from'],
													$data['messageId'],
													date( 'c' ),
													$sender,
													$data['to'],
													$data['cc'],
													isset( $data['metadata'] ) ? $data['metadata'] : array(),
													$subject,
													$content,
													$attachments,
													$hashes
												);

												$recipients = array_unique( array_merge( $data['to'], $data['cc'], $data['bcc'] ) );

												$recipientsValid = true;
												$cL1 = count( $recipients );
												for( $iL1 = 0; ( $recipientsValid && ( $iL1 < $cL1 ) ); $iL1++ ) {
													$recipientsValid = IsValidAddress( $recipients[ $iL1 ] );
												}
												if( $recipientsValid ) {
													$thread = isset( $data['metadata']['thread'] ) ? $data['metadata']['thread'] : $data['messageId'];
													foreach( $recipients as $recipient ) {
														list( $user, $domain ) = explode( '@', $recipient, 2 );
														if( ( $domain === $GLOBALS['serverAddress'] ) && ( 'SYSTEM' !== $user ) ) {
															$statement = QueryCache( 'userCheck' );
															$statement->execute( array( ':address' => $recipient ) );
															if( !empty( $statement->fetchAll() ) ) {
																if( !RecipientAdd( $data['messageId'], $recipient ) ) {
																	error_log( 'Failed to add recipient `' . $recipient . '` for message `' . $data['messageId'] . '`' );
																}
															} else {
																	Bounce(
																		$data['from'],
																		'user',
																		$data['messageId'],
																		$thread,
																		$subject,
																		date( 'c' ),
																		$recipient
																	);
															}
														} else {
															if( !OutgoingAdd( $data['messageId'], $recipient ) ) {
																Bounce(
																	$data['from'],
																	'outgoing',
																	$data['messageId'],
																	$thread,
																	$subject,
																	date( 'c' ),
																	$recipient
																);
															}
														}
													}
													$returnValue = array( 'status' => 200, 'type' => 'json', 'data' => array( 'result' => true ) );
												} else {
													$returnValue = array( 'status' => 400, 'type' => 'json', 'data' => array( 'error' => 'Invalid recipients' ) );
												}
											} else {
												$returnValue = array( 'status' => 401, 'type' => 'json', 'data' => array( 'error' => 'Invalid signature' ) );
											}
										} else {
											$returnValue = array( 'status' => 401, 'type' => 'json', 'data' => array( 'error' => 'Expired timestamp' ) );
										}
									} else {
										$returnValue = array( 'status' => 401, 'type' => 'json', 'data' => array( 'error' => 'Invalid token' ) );
									}
								} else {
										$returnValue = array( 'status' => 404, 'type' => 'json', 'data' => array( 'error' => 'Unknown sender' ) );
								}
							}
						}
					}
				}
			}
		} else {
			$returnValue = array( 'status' => 413, 'type' => 'json', 'data' => array( 'error' => 'Message too large' ) );
		}
	}

	return $returnValue;
}

function SaveMessage( $recipient, $messageId, $date, $from, $to, $cc, $metadata, $subject, $content, $attachments, $hashes = array() ) {
	$returnValue = false;

	try {
		$statement = QueryCache( 'userCheck' );
		$statement->execute( array( ':address' => $recipient ) );
		if( !empty( $statement->fetchAll() ) ) {
			$GLOBALS['pdo']->beginTransaction();
			$statement = QueryCache( 'messageCheck' );
			$statement->execute( array( ':messageId' => $messageId ) );
			if( empty( $statement->fetchAll() ) ) {
				$params = array(
					':messageId' => $messageId,
					':sender' => $from,
					':date' => $date,
					':subject' => $subject,
					':content' => $content
				);
				if( QueryCache( 'messageInsert' )->execute( $params ) ) {
					$params = array(
						':messageId' => $messageId
					);
					if( !empty( $metadata ) ) {
						$statement = QueryCache( 'metadataInsert' );
						foreach( $metadata AS $name => $value ) {
							if( !$statement->execute(
								array_merge(
									$params,
									array(
										':name' => $name,
										':value' => $value,
									)
								)
							)
							) {
								throw new Exception( 'Failed to insert metadata: `' . $name . '` = `' . $value . '`' );
							}
						}
					}
					if( !empty( $to ) ) {
						$statement = QueryCache( 'addressInsert' );
						foreach( $to as $address ) {
							$params = array_merge(
								$params,
								array(
									':address' => $address,
									':type' => 'to',
								)
							);
							if( !$statement->execute( $params ) ) {
								throw new Exception( 'Failed to insert "to" address: `' . $address . '` for message `' . $messageId . '`' );
							}
						}
					}
					if( !empty( $cc ) ) {
						$statement = QueryCache( 'addressInsert' );
						foreach( $cc as $address ) {
							$params = array_merge(
								$params,
								array(
									':address' => $address,
									':type' => 'cc',
								)
							);
							if( !$statement->execute( $params ) ) {
								throw new Exception( 'Failed to insert "cc" address: `' . $address . '` for message `' . $messageId . '`' );
							}
						}
					}
					if( !empty( $attachments ) ) {
						$attachmentCheck = QueryCache( 'attachmentCheck' );
						$attachmentAdd = QueryCache( 'attachmentInsert' );
						$statement = QueryCache( 'messageAttachmentInsert' );
						foreach( $attachments as $attachment ) {
							$hash = isset( $hashes[ $attachment['filename'] ] ) ? $hashes[ $attachment['filename'] ] : hash( 'sha512', $attachment['content'] );
							$attachmentCheck->execute( array( ':hash' => $hash ) );
							if( empty( $attachmentCheck->fetchAll() ) ) {
								$attachmentAdd->execute(
									array(
										':hash' => $hash,
										':filename' => $attachment['filename'],
										':content' => $attachment['content'],
									)
								);
							}
							$statement->execute(
								array(
									':messageId' => $messageId,
									':hash' => $hash,
								)
							);
						}
					}
				}
			}
			if( !RecipientAdd( $messageId, $recipient ) ) {
				throw new Exception( 'Failed to insert message recipient: `' . $recipient . '` for message `' . $messageId . '`' );
			}
			$GLOBALS['pdo']->commit();
			$returnValue = true;
		} else {
			list( $user, $domain ) = explode( '@', $from, 2 );
			if( ( $domain === $GLOBALS['serverAddress'] ) && ( 'SYSTEM' !== $user ) ) {
				Bounce(
					$from,
					'user',
					$messageId,
					isset( $metadata['thread'] ) ? $metadata['thread'] : $messageId,
					$subject,
					date( 'c' ),
					$recipient
				);
			} else {
				throw new Exception( 'Recipient `' . $recipient . '` does not exist for message `' . $messageId . '`' );
			}
		}
	} catch( Exception $e ) {
		error_log( 'SaveMessage> ' . $e->getMessage() );
	}
	if( $GLOBALS['pdo']->inTransaction() ) {
		$GLOBALS['pdo']->rollBack();
	}
	return $returnValue;
}

if( !defined( 'WMTP_TEST' ) ) {
	$response = array(
		'type' => 'text',
		'status' => 500,
		'data' => 'Misconfigured: this application must be served from a /wmtp/ path.'
	);
	if( preg_match( '#/wmtp/#', $_SERVER['SCRIPT_NAME'] ) ) {
		$response = array(
			'type' => 'redirect',
			'status' => 302,
			'location' => 'wmail.php'
		);
		if( file_exists( __DIR__ . '/config.php' ) ) {
			include_once __DIR__ . '/config.php';
			$GLOBALS['serverAddress'] = preg_replace( '#/wmtp$#', '', dirname( $_SERVER['SCRIPT_NAME'] ) );
			if( ( null !== $GLOBALS['serverAddress'] ) && isset( $_SERVER['HTTP_HOST'] ) ) {
				$GLOBALS['serverAddress'] = $_SERVER['HTTP_HOST'] . $GLOBALS['serverAddress'];
			}

			$GLOBALS['pdo'] = new PDO(
				$config['db']['dsn'],
				$config['db']['username'],
				$config['db']['password']
			);
			$GLOBALS['pdo']->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION );
			$GLOBALS['cache'] = array();
			$GLOBALS['http'] = function ( $method, $url, $body = null, $headers = array () ) {
				$returnValue = false;
				$ch = curl_init( $url );
				curl_setopt( $ch, CURLOPT_RETURNTRANSFER, true );
				curl_setopt( $ch, CURLOPT_FOLLOWLOCATION, false );
				curl_setopt( $ch, CURLOPT_HEADER, true );
				if( 'POST' == $method ) {
					curl_setopt( $ch, CURLOPT_POST, true );
					curl_setopt( $ch, CURLOPT_POSTFIELDS, $body );
				}
				if( !empty( $headers ) ) {
					curl_setopt( $ch, CURLOPT_HTTPHEADER, $headers );
				}
				$raw = curl_exec( $ch );
				$info = curl_getinfo( $ch );
				$errno = curl_errno( $ch );
				curl_close( $ch );
				if( 0 === $errno ) {
					$headerSize = $info['header_size'];
					$returnValue = array(
						'status' => $info['http_code'],
						'headers' => substr( $raw, 0, $headerSize ),
						'body' => substr( $raw, $headerSize ),
					);
				}
				return $returnValue;
			};

			$action = isset( $_GET['action'] ) ? $_GET['action'] : '';

			switch( $action ) {
				case 'version': {
					$response = Version();
					break;
				}
			case 'incoming': {
				$response = array( 'status' => 413, 'type' => 'json', 'data' => array( 'error' => 'Message too large' ) );
				if( empty( $_SERVER['CONTENT_LENGTH'] ) || ( constant( 'MESSAGE_SIZE_LIMIT' ) >= (int) $_SERVER['CONTENT_LENGTH'] ) ) {
					$response = Incoming( file_get_contents( 'php://input' ) );
				}
				break;
			}
			case 'deliver': {
				$response = Deliver(
					isset( $_GET['messageId'] ) ? $_GET['messageId'] : null,
					isset( $_GET['secret'] ) ? $_GET['secret'] : null,
					isset( $_GET['recipient'] ) ? $_GET['recipient'] : null
				);
				break;
			}
			case 'send': {
				$response = array( 'status' => 413, 'type' => 'json', 'data' => array( 'error' => 'Message too large' ) );
				if( empty( $_SERVER['CONTENT_LENGTH'] ) || ( constant( 'MESSAGE_SIZE_LIMIT' ) >= (int) $_SERVER['CONTENT_LENGTH'] ) ) {
					$response = Send(
						isset( $_SERVER['CONTENT_TYPE'] ) ? $_SERVER['CONTENT_TYPE'] : '',
						file_get_contents( 'php://input' )
					);
				}
				break;
			}
				case 'cron': {
					$response = Cron();
					break;
				}
				default: {
					$response = array( 'status' => 302, 'type' => 'redirect', 'location' => 'wmail.php' );
				}
			}
		}
	}

	http_response_code( $response['status'] );
	switch( $response['type'] ) {
		case 'redirect': {
			header( 'Location: ' . $response['location'] );
			break;
		}
		case 'multipart/mixed': {
			$boundary = 'WebMailTrasferProtocol+';
			$chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
			for( $iL1 = 0; $iL1 < 16; $iL1++ ) {
				$boundary .= $chars[ random_int( 0, strlen( $chars ) - 1 ) ];
			}
			header( 'Content-Type: multipart/mixed; boundary=' . $boundary );
			echo '--' . $boundary . "\r\n";
			echo 'Content-Type: application/json' . "\r\n";
			echo "\r\n";
			echo json_encode( $response['data'] ) . "\r\n";
			foreach( $response['attachments'] as $attachment ) {
				echo '--' . $boundary . "\r\n";
				echo 'Content-Disposition: attachment; filename="' . $attachment['filename'] . '"' . "\r\n";
				echo "\r\n";
				echo $attachment['content'] . "\r\n";
			}
			?>--<?php
			echo $boundary . "--\r\n";
			break;
		}
		case 'json': {
			header( 'Content-Type: application/json' );
			echo json_encode( $response['data'] );
			break;
		}
		case 'text': {
			header( 'Content-Type: text/plain' );
			echo $response['data'];
			break;
		}
		default: {
			if( isset( $response['contentType'] ) ) {
				header( 'Content-Type: ' . $response['contentType'] );
			}
			echo isset( $response['body'] ) ? $response['body'] : '';
		}
	}
}
