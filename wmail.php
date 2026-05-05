<?php
define( 'VALIDATION-USERNAME', '/^[a-z0-9](?:[a-z0-9._-]*[a-z0-9])?$/' );

$colors = array(
	'dark' => array(
		'bg'             => '#272822', // bg0
		'panel'          => '#1e1f1c', // darker than bg0
		'text'           => '#f8f8f2', // fg0
		'text-muted'     => '#75715e', // fg2 (comments)
		'border'         => '#3e3d32', // bg1 (rulers)
		'row-hover'      => '#43443b', // bg2 (line highlight)
		'sidebar-bg'     => '#1e1f1c', // darker than bg0
		'sidebar-text'   => '#cfcfc2', // fg1 (soft text)
		'sidebar-active' => '#3e3d32', // bg1
		'sidebar-hover'  => '#2d2e2a', // between bg0 and bg1
		'sidebar-brand'  => '#a6e22e', // green (class names)
		'accent'         => '#66d9ef', // blue (functions, declarations)
		'accent-shadow'  => 'rgba(102, 217, 239, 0.15)',
		'accent-text'    => '#272822', // bg0 (dark text on cyan)
		'danger'         => '#f92672', // red (operators, control)
		'success'        => '#a6e22e', // green
		'tok-hi-bg'      => '#43443b', // bg2
		'tok-hi-border'  => '#75715e', // fg2
		'input-bg'       => '#272822', // bg0
		'input-border'   => '#75715e', // fg2
		'btn-bg'         => '#3e3d32', // bg1
		'btn-text'       => '#f8f8f2', // fg0
		'sidebar-alpha'  => 'rgba(255, 255, 255, .25)',
	),
	'light' => array(
		'bg'             => '#f4f5f7',
		'panel'          => '#ffffff',
		'text'           => '#1c1d20',
		'text-muted'     => '#7a7f8a',
		'border'         => '#e2e4e9',
		'row-hover'      => '#f0f4ff',
		'sidebar-bg'     => '#1a1a2e',
		'sidebar-text'   => '#aab2c0',
		'sidebar-active' => '#2d2d4e',
		'sidebar-hover'  => '#24243e',
		'sidebar-brand'  => '#ffffff',
		'accent'         => '#3b82f6',
		'accent-shadow'  => 'rgba(59, 130, 246, 0.14)',
		'accent-text'    => '#1e1f1c',
		'danger'         => '#dc2626',
		'success'        => '#16a34a',
		'tok-hi-bg'      => '#f0fdf4',
		'tok-hi-border'  => '#86efac',
		'input-bg'       => '#ffffff',
		'input-border'   => '#d1d5db',
		'btn-bg'         => '#e5e7eb',
		'btn-text'       => '#374151',
		'sidebar-alpha'  => 'rgba(255, 255, 255, .25)',
	),
);

$data = array(
	'params' => array(),
);

$serverAddress = preg_replace( '#/wmtp$#', '', dirname( $_SERVER['SCRIPT_NAME'] ) );
if( $serverAddress ) {
	$serverAddress = isset( $_SERVER['HTTP_HOST'] ) ? strtolower( $_SERVER['HTTP_HOST'] ) . $serverAddress : null;
}

if( defined( 'WMAIL_TEST' ) || ( null !== $serverAddress ) ) {
	// #region Polyfills
	if( !function_exists( 'random_bytes' ) ) {
		function random_bytes( $length ) {
			$returnValue = '';
			if( function_exists( 'openssl_random_pseudo_bytes' ) ) {
				$returnValue = openssl_random_pseudo_bytes( $length );
			} else {
				$cL1 = $length;
				for( $iL1 = 0; $iL1 < $cL1; $iL1++ ) {
					$returnValue .= chr( mt_rand( 0, 255 ) );
				}
			}
			return $returnValue;
		}
	}

	if( !function_exists( 'password_hash' ) ) {
		function password_hash( $password, $algo, $options = array() ) {
			$salt = isset( $options['salt'] ) ? $options['salt'] : random_bytes( 16 );
			$cost = isset( $options['cost'] ) ? (int) $options['cost'] : 10;
			return crypt( $password, sprintf( '$2y$%02d$', $cost ) . strtr( base64_encode( $salt ), '+', '.' ) );
		}
	}

	if( !function_exists( 'password_verify' ) ) {
		function password_verify( $password, $hash ) {
			return crypt( $password, $hash ) === $hash;
		}
	}
	// #endregion

	// #region Core functions
	function GenerateUUIDv6() {
		// 100-nanosecond intervals since Gregorian epoch (Oct 15, 1582)
		$ts = (int) ( microtime( true ) * 1.0e7 ) + 0x1B21DD213814000;

		$timeHigh = ( $ts >> 28 ) & 0xFFFFFFFF;
		$timeMid = ( $ts >> 12 ) & 0xFFFF;
		$timeLow = $ts & 0xFFF;

		// variant 10xx xxxx on first byte; remaining 7 bytes random
		$rand = random_bytes( 8 );
		$rand[0] = chr( ( ord( $rand[0] ) & 0x3F ) | 0x80 );
		$hex = bin2hex( $rand );

		return sprintf(
			'%08x-%04x-%04x-%s-%s',
			$timeHigh,
			$timeMid,
			0x6000 | $timeLow,
			substr( $hex, 0, 4 ),
			substr( $hex, 4 ),
		);
	}

	function Install( $dsn, $dbUsername, $dbPassword, $address, $password, $pdo = null ) {
		$returnValue = array();
		try {
			if( null === $pdo ) {
				$pdo = new PDO( $dsn, $dbUsername, $dbPassword );
				$pdo->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION );
			}
			$GLOBALS['pdo'] = $pdo;
			$schema = array(
				'users' => 'CREATE TABLE IF NOT EXISTS users (
					address            TEXT    NOT NULL PRIMARY KEY,
					password           TEXT    NOT NULL,
					role               TEXT    NOT NULL DEFAULT "user",
					forcePasswordReset INTEGER NOT NULL DEFAULT 1
				)',
				'tokens' => 'CREATE TABLE IF NOT EXISTS tokens (
					publicId  TEXT     NOT NULL PRIMARY KEY,
					address   TEXT     NOT NULL,
					secret    TEXT     NOT NULL,
					name      TEXT,
					createdAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
					expireAt  DATETIME DEFAULT NULL
				)',
				'attachments' => 'CREATE TABLE IF NOT EXISTS attachments (
					hash     TEXT NOT NULL PRIMARY KEY,
					filename TEXT NOT NULL,
					content  BLOB NOT NULL
				)',
				'messages' => 'CREATE TABLE IF NOT EXISTS messages (
					messageId   TEXT     PRIMARY KEY,
					sender      TEXT     NOT NULL,
					date        DATETIME NOT NULL,
					subject     TEXT,
					content     TEXT
				)',
				'messageRecipients' => 'CREATE TABLE IF NOT EXISTS messageRecipients (
					messageId    TEXT     NOT NULL REFERENCES messages( messageId ),
					address      TEXT     NOT NULL,
					date DATETIME,
					PRIMARY KEY( messageId, address )
				)',
				'messageAddresses' => 'CREATE TABLE IF NOT EXISTS messageAddresses (
					messageId TEXT NOT NULL REFERENCES messages( messageId ),
					address   TEXT NOT NULL,
					type      TEXT NOT NULL,
					PRIMARY KEY( messageId, address, type )
				)',
				'messageMetadata' => 'CREATE TABLE IF NOT EXISTS messageMetadata (
					messageId TEXT NOT NULL REFERENCES messages( messageId ),
					name      TEXT NOT NULL,
					value     TEXT NOT NULL,
					PRIMARY KEY( messageId, name )
				)',
				'messageAttachments' => 'CREATE TABLE IF NOT EXISTS messageAttachments (
					messageId      TEXT NOT NULL REFERENCES messages( messageId ),
					attachmentHash TEXT NOT NULL REFERENCES attachments( hash ),
					PRIMARY KEY( messageId, attachmentHash )
				)',
				'outgoing' => 'CREATE TABLE IF NOT EXISTS outgoing (
					messageId   TEXT      NOT NULL REFERENCES messages( messageId ),
					address     TEXT      NOT NULL,
					secret      BLOB      NOT NULL,
					lastAttempt BIGINT,
					PRIMARY KEY( messageId, address )
				)',
				'logIncoming' => 'CREATE TABLE IF NOT EXISTS logIncoming (
					messageId  TEXT     NOT NULL,
					recipient  TEXT     NOT NULL,
					receivedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
					PRIMARY KEY( messageId, recipient )
				)',
			);
			$returnValue['value'] = true;
			foreach( $schema as $table ) {
				$returnValue['value'] &= ( false !== $pdo->exec( $table ) );
			}
			if( $returnValue['value'] ) {
				$returnValue = CreateUser( $address, $password, 'owner' );
			} else {
				$returnValue['error'] = 'Failed to create tables';
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function CanManipulate( $actor, $target ) {
		$returnValue = false;
		$roles = array(
			'owner' => 3,
			'admin' => 2,
			'user' => 1
		);
		if( isset( $roles[ $actor ] ) && isset( $roles[ $target ] ) ) {
			$returnValue = $roles[ $actor ] > $roles[ $target ];
		}
		return $returnValue;
	}

	function Login( $address, $password ) {
		$returnValue = array();
		$tmpArray = GetUser( $address );
		if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
			$row = $tmpArray['value'];
			if( password_verify( $password, $row['password'] ) ) {
				session_regenerate_id( true );
				$_SESSION['address'] = $address;
				$_SESSION['role'] = $row['role'];
				$_SESSION['forcePasswordReset'] = !empty( $row['forcePasswordReset'] );
				$_SESSION['secret'] = bin2hex( random_bytes( 16 ) );
			}
		}
		return $returnValue;
	}

	function GetMessages( $address, $page = 1 ) {
		$limit = 10;
		$offset = ( $page - 1 ) * $limit;
		$returnValue = array(
			'value' => array(
				'threads' => array(),
				'page' => $page,
				'hasMore' => false
			)
		);

		try {
			$db = $GLOBALS['pdo'];

			// Get paginated thread root IDs (newest first)
			// A "thread" = shared metadata.thread value, or messageId for standalone messages
			$stmt = $db->prepare( '
				SELECT
					COALESCE(
						( SELECT mm.value FROM messageMetadata mm
						  WHERE mm.messageId = m.messageId AND mm.name = \'thread\' ),
						m.messageId
					) AS threadId,
					COUNT(*) AS count,
					MAX( m.date ) AS lastDate
				FROM messageRecipients mr
				INNER JOIN messages m ON m.messageId = mr.messageId
				WHERE mr.address = :address
				GROUP BY threadId
				ORDER BY lastDate DESC
				LIMIT :limit OFFSET :offset' );
			if( $stmt ) {
				$stmt->execute( array( ':address' => $address, ':limit' => $limit + 1, ':offset' => $offset ) );
				$threadRows = $stmt->fetchAll( PDO::FETCH_ASSOC );

				if( count( $threadRows ) > $limit ) {
					$returnValue['value']['hasMore'] = true;
					array_pop( $threadRows );
				}

				$threadIds = array();
				$countMap = array();
				foreach( $threadRows as $row ) {
					$threadIds[] = $row['threadId'];
					$countMap[ $row['threadId'] ] = (int)$row['count'];
				}

				if( 0 < count( $threadIds ) ) {
					// Fetch only the latest message per thread (for inbox summary row)
					$placeholders = implode( ',', array_fill( 0, count( $threadIds ), '?' ) );
					$msgQuery = '
						SELECT m.messageId, m.sender, m.date AS messageDate, m.subject,
							COALESCE(
								( SELECT mm.value FROM messageMetadata mm
								  WHERE mm.messageId = m.messageId AND mm.name = \'thread\' ),
								m.messageId
							) AS threadId
						FROM messageRecipients mr
						INNER JOIN messages m ON m.messageId = mr.messageId
						WHERE mr.address = ?
							AND COALESCE(
								( SELECT mm3.value FROM messageMetadata mm3
								  WHERE mm3.messageId = m.messageId AND mm3.name = \'thread\' ),
								m.messageId
							) IN ( ' . $placeholders . ' )
						ORDER BY m.date DESC';

					$params = array_merge( array( $address ), $threadIds );
					$stmt = $db->prepare( $msgQuery );
					if( $stmt ) {
						$stmt->execute( $params );
						$messages = $stmt->fetchAll( PDO::FETCH_ASSOC );

						// Keep only the latest (first) message per thread (ORDER BY m.date DESC)
						$latest = array();
						foreach( $messages as $msg ) {
							$tid = $msg['threadId'];
							if( !isset( $latest[ $tid ] ) ) {
								$latest[ $tid ] = $msg;
							}
						}

						// Build threads array preserving pagination order
						foreach( $threadIds as $tid ) {
							if( isset( $latest[ $tid ] ) ) {
								$msg = $latest[ $tid ];
								$count = isset( $countMap[ $tid ] ) ? $countMap[ $tid ] : 1;
								$thread = array(
									'count' => $count,
									'messageId' => $msg['messageId'],
									'sender' => $msg['sender'],
									'messageDate' => $msg['messageDate'],
									'subject' => $msg['subject'],
								);
								if( 1 < $count ) {
									$thread['threadId'] = $tid;
								}
								$returnValue['value']['threads'][] = $thread;
							}
						}
					}
				}
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}

		return $returnValue;
	}

	function GetThreadMessages( $address, $threadId ) {
		$returnValue = array();
		try {
			$stmt = $GLOBALS['pdo']->prepare(
				'SELECT m.messageId, m.sender, m.date AS messageDate, m.subject
				FROM messageRecipients mr
				INNER JOIN messages m ON m.messageId = mr.messageId
				WHERE mr.address = :address
				AND COALESCE(
					( SELECT mm.value FROM messageMetadata mm
					  WHERE mm.messageId = m.messageId AND mm.name = \'thread\' ),
					m.messageId
				) = :threadId
				ORDER BY m.date DESC'
			);
			if( $stmt->execute( array( ':address' => $address, ':threadId' => $threadId ) ) ) {
				$returnValue['value'] = array(
					'messages' => $stmt->fetchAll( PDO::FETCH_ASSOC )
				);
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function GetMessage( $address, $messageId ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare( '
					SELECT m.messageId, m.sender, m.date AS messageDate, m.subject, m.content,
					( SELECT mm.value FROM messageMetadata mm
					  WHERE mm.messageId = m.messageId AND mm.name = "thread" ) AS threadId,
					( SELECT mm2.value FROM messageMetadata mm2
					  WHERE mm2.messageId = m.messageId AND mm2.name = "inReplyTo" ) AS inReplyTo
					FROM   messageRecipients mr
					JOIN   messages m ON m.messageId = mr.messageId
					WHERE  mr.address  = :address
						AND  m.messageId = :messageId
				' ),
				'params' => array(
					':address' => $address,
					':messageId' => $messageId
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$message = $statement['prepared']->fetch( PDO::FETCH_ASSOC );
				if( $message ) {
					$statement['prepared'] = $GLOBALS['pdo']->prepare( '
						SELECT ma.address, ma.type
						FROM   messageAddresses ma
						WHERE  ma.messageId = :messageId
							AND  ma.type IN ( "to", "cc" )
					' );
					unset( $statement['params'][':address'] );
					if( $statement['prepared']->execute( $statement['params'] ) ) {
						$message['to'] = array();
						$message['cc'] = array();
						foreach( $statement['prepared']->fetchAll( PDO::FETCH_ASSOC ) as $row ) {
							if( 'to' == $row['type'] ) {
								$message['to'][] = $row['address'];
							} else {
								$message['cc'][] = $row['address'];
							}
						}

						$statement['prepared'] = $GLOBALS['pdo']->prepare( '
							SELECT at.filename
							FROM   messageAttachments ma
							JOIN   attachments at ON at.hash = ma.attachmentHash
							WHERE  ma.messageId = :messageId
						' );
						if( $statement['prepared']->execute( $statement['params'] ) ) {
							$message['attachments'] = $statement['prepared']->fetchAll( PDO::FETCH_COLUMN );
								$message['threadId'] = isset( $message['threadId'] ) ? $message['threadId'] : null;
								$message['inReplyTo'] = isset( $message['inReplyTo'] ) ? $message['inReplyTo'] : null;
								$returnValue['value'] = $message;
						}
					}
				}
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function GetAttachment( $address, $messageId, $filename ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					SELECT at.content, at.filename
					FROM   messageAttachments ma
					JOIN   attachments at ON at.hash = ma.attachmentHash
					JOIN   messageRecipients mr ON mr.messageId = ma.messageId
					WHERE  ma.messageId = :messageId
						AND  at.filename  = :filename
						AND  mr.address   = :address
				'
			),
				'params' => array(
					':messageId' => $messageId,
					':filename' => $filename,
					':address' => $address
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = $statement['prepared']->fetch( PDO::FETCH_ASSOC );
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function GetTokens( $address ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					SELECT publicId, name, createdAt, expireAt FROM tokens
					WHERE  address = :address
						AND  name IS NOT NULL
					ORDER  BY createdAt DESC
				'
			),
				'params' => array(
					':address' => $address
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = $statement['prepared']->fetchAll( PDO::FETCH_ASSOC );
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function CreateToken( $address, $name, $expireAt = null ) {
		$returnValue = array();
		try {
			$publicId = bin2hex( random_bytes( 16 ) );
			$secret = bin2hex( random_bytes( 32 ) );
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					INSERT INTO tokens
					( address, publicId, secret, name, expireAt )
					VALUES
					( :address, :publicId, :secret, :name, :expireAt )
				'
			),
				'params' => array(
					':address' => $address,
					':publicId' => $publicId,
					':secret' => $secret,
					':name' => $name,
					':expireAt' => $expireAt
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = array(
					'publicId' => $publicId,
					'secret' => $secret,
					'name' => $name,
					'expireAt' => $expireAt
				);
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function DeleteToken( $address, $publicId ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					DELETE FROM tokens
					WHERE address = :address
						AND publicId = :publicId
				'
			),
				'params' => array(
					':address' => $address,
					':publicId' => $publicId
				),
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = $statement['prepared']->rowCount();
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function GetUsers() {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					SELECT address, role FROM users
					ORDER BY role DESC, address ASC
				'
			),
				'params' => array()
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = $statement['prepared']->fetchAll( PDO::FETCH_ASSOC );
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function GetUser( $address ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					SELECT address, password, role, forcePasswordReset FROM users
					WHERE address = :address
				'
			),
				'params' => array(
					':address' => $address
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = $statement['prepared']->fetch( PDO::FETCH_ASSOC );
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function CreateUser( $address, $password, $role ) {
		$returnValue = array();

		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					INSERT INTO users ( address, password, role, forcePasswordReset )
					VALUES ( :address, :password, :role, 1 )
				'
			),
				'params' => array(
					':address' => $address,
					':password' => password_hash( $password, PASSWORD_BCRYPT ),
					':role' => $role,
				)
			);
			$returnValue['value'] = $statement['prepared']->execute( $statement['params'] );
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function DeleteUser( $address ) {
		$returnValue = array();
		try {
			$GLOBALS['pdo']->beginTransaction();
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					DELETE FROM tokens
					WHERE address = :address
				'
			),
				'params' => array( ':address' => $address )
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$statement['prepared'] = $GLOBALS['pdo']->prepare(
					'
					DELETE FROM messageRecipients
					WHERE address = :address
				'
				);
				if( $statement['prepared']->execute( $statement['params'] ) ) {
					$statement['prepared'] = $GLOBALS['pdo']->prepare(
						'
						DELETE FROM outgoing
						WHERE address = :address
					'
					);
					if( $statement['prepared']->execute( $statement['params'] ) ) {
						$statement['prepared'] = $GLOBALS['pdo']->prepare(
							'
							DELETE FROM users
							WHERE address = :address
						'
						);
						if( $statement['prepared']->execute( $statement['params'] ) ) {
										$returnValue['value'] = $GLOBALS['pdo']->commit();
						}
					}
				}
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		if( $GLOBALS['pdo']->inTransaction() ) {
			$GLOBALS['pdo']->rollBack();
		}
		return $returnValue;
	}

	function DeleteMessage( $address, $messageId ) {
		$returnValue = array();
		try {
			$GLOBALS['pdo']->beginTransaction();
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
				DELETE FROM messageRecipients
				WHERE messageId = :messageId AND address = :address
			'
			),
				'params' => array(
					':messageId' => $messageId,
					':address' => $address
				)
			);
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				if( $statement['prepared']->rowCount() ) {
					$statement['prepared'] = $GLOBALS['pdo']->prepare(
						'SELECT 1 FROM messageRecipients WHERE messageId = :messageId'
					);
					unset( $statement['params'][':address'] );
					if( $statement['prepared']->execute( $statement['params'] ) ) {
						if( !$statement['prepared']->fetch() ) {
							$statement['prepared'] = $GLOBALS['pdo']->prepare( '
								SELECT attachmentHash
								FROM   messageAttachments
								WHERE  messageId = :messageId
							'
							);
							if( $statement['prepared']->execute( $statement['params'] ) ) {
								$attachmentHashes = $statement['prepared']->fetchAll( PDO::FETCH_COLUMN, 0 );
								$statement['prepared'] = $GLOBALS['pdo']->prepare( '
									DELETE FROM messageAttachments
									WHERE messageId = :messageId
								' );
								if( $statement['prepared']->execute( $statement['params'] ) ) {
									foreach( $attachmentHashes as $hash ) {
										$refCheck = $GLOBALS['pdo']->prepare(
											'
											SELECT 1
											FROM   messageAttachments
											WHERE  attachmentHash = :hash
										'
										);
										$refCheck->execute( array( ':hash' => $hash ) );
										if( !$refCheck->fetch() ) {
											$GLOBALS['pdo']->prepare( 'DELETE FROM attachments WHERE hash = :hash' )->execute( array( ':hash' => $hash ) );
										}
									}
									$statement['prepared'] = $GLOBALS['pdo']->prepare( '
										DELETE FROM messageMetadata
										WHERE messageId = :messageId
									' );
									if( $statement['prepared']->execute( $statement['params'] ) ) {
										$statement['prepared'] = $GLOBALS['pdo']->prepare( '
											DELETE FROM messageAddresses
											WHERE messageId = :messageId
										' );
										if( $statement['prepared']->execute( $statement['params'] ) ) {
											$statement['prepared'] = $GLOBALS['pdo']->prepare( '
												DELETE FROM messages
												WHERE messageId = :messageId
											' );
											if( $statement['prepared']->execute( $statement['params'] ) ) {
												$returnValue['value'] = $GLOBALS['pdo']->commit();
											}
										}
									}
								}
							}
						} else {
							$returnValue['value'] = $GLOBALS['pdo']->commit();
						}
					}
				} else {
					$returnValue['status'] = 404;
				}
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		if( $GLOBALS['pdo']->inTransaction() ) {
			$GLOBALS['pdo']->rollBack();
		}
		return $returnValue;
	}

	function ChangePassword( $address, $newPassword, $forcePasswordReset = 0 ) {
		$returnValue = array();
		try {
			$statement = array(
				'prepared' => $GLOBALS['pdo']->prepare(
				'
					UPDATE users
					SET password = :password, forcePasswordReset = :forcePasswordReset
					WHERE address = :address
				'
			),
				'params' => array(
					':address' => $address,
					':password' => password_hash( $newPassword, PASSWORD_BCRYPT ),
					':forcePasswordReset' => $forcePasswordReset,
				)
			);
			$returnValue['value'] = false;
			if( $statement['prepared']->execute( $statement['params'] ) ) {
				$returnValue['value'] = ( 0 < $statement['prepared']->rowCount() );
			}
		} catch( PDOException $e ) {
			$returnValue['error'] = $e->getMessage();
		}
		return $returnValue;
	}

	function ResetUserPassword( $address ) {
		$returnValue = array();
		$chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghjkmnpqrstuvwxyz23456789';
		$charsLen = strlen( $chars );
		$newPassword = '';
		for( $iL1 = 0; $iL1 < 16; $iL1++ ) {
			$newPassword .= $chars[ random_int( 0, $charsLen - 1 ) ];
		}
		$tmpArray = ChangePassword( $address, $newPassword, 1 );
		if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
			$returnValue['value'] = $newPassword;
		} else {
			$returnValue['error'] = isset( $tmpArray['error'] ) ? $tmpArray['error'] : 'Failed to reset password';
		}
		return $returnValue;
	}

	// #endregion
} else {
	$data['status'] = 200;
	$data['type'] = 'html';
	$data['page'] = 'error';
	$data['title'] = 'wmail — Error';
	$data['body'] = 'Misconfigured: this application must be served from a /wmtp/ path.';
}

if( !defined( 'WMAIL_TEST' ) ) {
	if( null !== $serverAddress ) {
		$action = isset( $_GET['action'] ) ? $_GET['action'] : '';
		if( file_exists( 'config.php' ) ) {
			include 'config.php';
		}
		if( !empty( $config ) ) {
			session_start();
			$GLOBALS['pdo'] = new PDO( $config['db']['dsn'], $config['db']['username'], $config['db']['password'] );
			$GLOBALS['pdo']->setAttribute( PDO::ATTR_ERRMODE, PDO::ERRMODE_EXCEPTION );

			if( isset( $_SESSION['address'] ) ) {
				if( !empty( $action ) ) {
					$data['status'] = 200;
					$data['type'] = 'json';
					$csrfValid = true;
					$csrfExempt = array( 'messages', 'thread', 'message', 'attachment', 'tokens', 'users', 'queue' );
					if( !defined( 'WMAIL_TEST' ) && !in_array( $action, $csrfExempt ) ) {
						$csrfTimestamp = isset( $_SERVER['HTTP_X_CSRF_TIMESTAMP'] ) ? $_SERVER['HTTP_X_CSRF_TIMESTAMP'] : '';
						$csrfSignature = isset( $_SERVER['HTTP_X_CSRF_SIGNATURE'] ) ? $_SERVER['HTTP_X_CSRF_SIGNATURE'] : '';
						$csrfExpected  = hash_hmac( 'sha256', $csrfTimestamp, $_SESSION['secret'] );
						$csrfAge       = abs( time() - intval( $csrfTimestamp ) );
						if( '' === $csrfTimestamp || !hash_equals( $csrfExpected, $csrfSignature ) || $csrfAge > 300 ) {
							$data['status'] = 403;
							$data['error'] = 'Invalid CSRF token.';
							$data['type'] = 'json';
							$csrfValid = false;
						}
					}
					if( $csrfValid ) {
						switch( $action ) {
							case 'logout': {
								session_destroy();
								$data['status'] = 302;
								$data['type'] = 'redirect';
								break;
							}
							case 'messages': {
								$page = isset( $_GET['page'] ) ? max( 1, (int)$_GET['page'] ) : 1;
								$tmpArray = GetMessages( $_SESSION['address'], $page );
								$data['value'] = $tmpArray['value'];
								break;
							}
							case 'thread': {
								$threadId = isset( $_GET['threadId'] ) ? $_GET['threadId'] : null;
								if( $threadId ) {
									$tmpArray = GetThreadMessages( $_SESSION['address'], $threadId );
									if( isset( $tmpArray['value'] ) ) {
										$data['value'] = $tmpArray['value'];
									} else {
										$data['status'] = 500;
									}
								} else {
									$data['status'] = 400;
								}
								break;
							}
							case 'message': {
								if( !empty( $_GET['messageId'] ) ) {
									$tmpArray = GetMessage( $_SESSION['address'], $_GET['messageId'] );
									if( array_key_exists( 'value', $tmpArray ) ) {
										$data['value'] = $tmpArray['value'];
									}
								} else {
									$data['status'] = 404;
									$data['type'] = 'json';
								}
								break;
							}
							case 'attachment': {
								if( !empty( $_GET['messageId'] ) && !empty( $_GET['filename'] ) ) {
									$tmpArray = GetAttachment( $_SESSION['address'], $_GET['messageId'], $_GET['filename'] );
									if( !empty( $tmpArray['value'] ) ) {
										$data['type'] = 'binary';
										$data['filename'] = $tmpArray['value']['filename'];
										$data['content'] = $tmpArray['value']['content'];
									} else {
										$data['status'] = 404;
										$data['type'] = 'json';
										$data['body'] = null;
									}
								}
								break;
							}
							case 'tokens': {
								$tmpArray = GetTokens( $_SESSION['address'] );
								if( isset( $tmpArray['value'] ) ) {
									$data['value'] = $tmpArray['value'];
								} else {
									$data['status'] = 500;
								}
								break;
							}
							case 'token_create': {
								$name = isset( $_POST['name'] ) ? $_POST['name'] : null;
								$expireAt = isset( $_POST['expireAt'] ) ? $_POST['expireAt'] : null;
								$tmpArray = CreateToken( $_SESSION['address'], $name, $expireAt );
								if( isset( $tmpArray['value'] ) ) {
									$data['value'] = $tmpArray['value'];
								} else {
									$data['status'] = 500;
								}
								break;
							}
							case 'token_delete': {
								$tokenId = isset( $_GET['tokenId'] ) ? $_GET['tokenId'] : null;
								if( $tokenId ) {
									$tmpArray = DeleteToken( $_SESSION['address'], $tokenId );
									if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
										$data['value'] = array( 'result' => true );
									}
								} else {
									$data['status'] = 400;
								}
								break;
							}
							case 'users': {
								if( in_array( $_SESSION['role'], array( 'admin', 'owner' ) ) ) {
									$tmpArray = GetUsers();
									if( isset( $tmpArray['value'] ) ) {
										$data['value'] = $tmpArray['value'];
									} else {
										$data['status'] = 500;
									}
								} else {
									$data['status'] = 403;
								}
								break;
							}
							case 'queue': {
								if( in_array( $_SESSION['role'], array( 'admin', 'owner' ) ) ) {
									try {
										$statement = $GLOBALS['pdo']->prepare(
										'
											SELECT o.messageId, m.sender, m.subject, m.date AS messageDate, o.address AS recipient, o.lastAttempt
											FROM   outgoing o
											JOIN   messages m ON m.messageId = o.messageId
											ORDER BY CASE WHEN o.lastAttempt IS NULL THEN 0 ELSE 1 END, o.lastAttempt ASC
											LIMIT 500
										'
										);
										if( $statement->execute() ) {
												$data['value'] = $statement->fetchAll( PDO::FETCH_ASSOC );
										} else {
											$data['status'] = 500;
										}
									} catch( PDOException $e ) {
										$data['status'] = 500;
									}
								} else {
									$data['status'] = 403;
								}
								break;
							}
							case 'user_create': {
								$role = isset( $_POST['role'] ) ? $_POST['role'] : 'user';
								if( CanManipulate( $_SESSION['role'], $role ) ) {
									$username = isset( $_POST['username'] ) ? trim( strtolower( $_POST['username'] ) ) : '';
									if( preg_match( constant( 'VALIDATION-USERNAME' ), $username ) ) {
										$address = $username . '@' . $serverAddress;
										$password = isset( $_POST['password'] ) ? $_POST['password'] : '';
										if( $password ) {
											$tmpArray = CreateUser( $address, $password, $role );
											if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
												$data['value'] = true;
											} else {
												$data['status'] = 500;
											}
										} else {
											$data['status'] = 400;
										}
									} else {
										$data['status'] = 400;
									}
								} else {
									$data['status'] = 403;
								}
								break;
							}
							case 'user_delete': {
								$targetAddress = isset( $_GET['address'] ) ? $_GET['address'] : null;
								if( $targetAddress ) {
									$target = GetUser( $targetAddress );
									if( isset( $target['value'] ) && $target['value'] ) {
										if( CanManipulate( $_SESSION['role'], $target['value']['role'] ) ) {
											$tmpArray = DeleteUser( $targetAddress );
											if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
												$data['value'] = array( 'result' => true );
											} else {
												$data['status'] = 500;
											}
										} else {
											$data['status'] = 403;
										}
									} else {
										$data['status'] = 404;
									}
								} else {
									$data['status'] = 400;
								}
								break;
							}
							case 'password_change': {
								$newPassword = isset( $_POST['password'] ) ? $_POST['password'] : '';
								$confirmPassword = isset( $_POST['password_confirm'] ) ? $_POST['password_confirm'] : '';
								if( $newPassword && ( $newPassword === $confirmPassword ) ) {
									$tmpArray = ChangePassword( $_SESSION['address'], $newPassword, 0 );
									if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
										$_SESSION['forcePasswordReset'] = false;
										$data['value'] = array( 'result' => TRUE );
									} else {
										$data['status'] = 500;
										$data['error'] = 'Failed to change password.';
									}
								} else {
									$data['status'] = 400;
									$data['error'] = 'Passwords do not match.';
								}
								break;
							}
							case 'password_reset': {
								$targetAddress = isset( $_GET['address'] ) ? $_GET['address'] : null;
								if( $targetAddress ) {
									$target = GetUser( $targetAddress );
									if( isset( $target['value'] ) && $target['value'] ) {
										if( CanManipulate( $_SESSION['role'], $target['value']['role'] ) ) {
											$tmpArray = ResetUserPassword( $targetAddress );
											if( isset( $tmpArray['value'] ) ) {
												$data['value'] = $tmpArray['value'];
											} else {
												$data['status'] = 500;
											}
										} else {
											$data['status'] = 403;
										}
									} else {
										$data['status'] = 404;
									}
								} else {
									$data['status'] = 400;
								}
								break;
							}
							case 'message_delete': {
								$messageId = isset( $_GET['messageId'] ) ? $_GET['messageId'] : null;
								if( $messageId ) {
									$tmpArray = DeleteMessage( $_SESSION['address'], $messageId );
									if( isset( $tmpArray['value'] ) && $tmpArray['value'] ) {
										$data['value'] = array( 'result' => true );
									} else if( isset( $tmpArray['status'] ) ) {
										$data['status'] = $tmpArray['status'];
									} else {
										$data['status'] = 500;
									}
								} else {
									$data['status'] = 400;
								}
								break;
							}
							default: {
								$data['status'] = 404;
								$data['type'] = 'json';
							}
						}
					}
				} else {
					if( !empty( $_SESSION['forcePasswordReset'] ) ) {
						$data['status'] = 200;
						$data['type'] = 'html';
						$data['page'] = 'password_change';
						$data['title'] = 'wmail — Change password';
						$data['params']['secret'] = $_SESSION['secret'];
					} else {
						$data['status'] = 200;
						$data['type'] = 'html';
						$data['page'] = 'app';
						$data['title'] = 'wmail';
						$data['address'] = $_SESSION['address'];
						$data['params']['secret'] = $_SESSION['secret'];
					}
				}
			} else {
				if( !empty( $action ) && ( 'login' !== $action ) ) {
					$data['status'] = 401;
					$data['type'] = 'json';
					$data['error'] = 'Unauthorized';
				} else {
					$data['status'] = 200;
					$data['type'] = 'html';
					$data['page'] = 'login';
					$data['title'] = 'wmail — Sign in';
					switch( $action ) {
						case 'login': {
							$csrf = isset( $_POST['csrf'] ) ? $_POST['csrf'] : '';
							if( !isset( $_SESSION['csrf'] ) || !hash_equals( $_SESSION['csrf'], $csrf ) ) {
								$data['error'] = 'Invalid request.';
								$_SESSION['csrf'] = bin2hex( random_bytes( 16 ) );
								$data['params']['csrf'] = $_SESSION['csrf'];
								break;
							}
							unset( $_SESSION['csrf'] );
							$address = isset( $_POST['address'] ) ? strtolower( $_POST['address'] ) : '';
							$password = isset( $_POST['password'] ) ? $_POST['password'] : '';
							Login( $address, $password );
							if( isset( $_SESSION['address'] ) ) {
								$data['status'] = 302;
								$data['type'] = 'redirect';
							} else {
								$_SESSION['csrf'] = bin2hex( random_bytes( 16 ) );
								$data['error'] = 'Invalid credentials.';
								$data['params']['csrf'] = $_SESSION['csrf'];
							}
							break;
						}
					}
					if( !isset( $data['params']['csrf'] ) ) {
						$_SESSION['csrf'] = bin2hex( random_bytes( 16 ) );
						$data['params']['csrf'] = $_SESSION['csrf'];
					}
				}
			}
		} else {
			$data['status'] = 200;
			$data['type'] = 'html';
			$data['page'] = 'error';
			$database = array(
				'type' => isset( $_POST['dbType'] ) ? $_POST['dbType'] : 'sqlite',
				'path' => !empty( $_POST['dbPath'] ) ? $_POST['dbPath'] : '../../wmtp.sqlite',
				'host' => !empty( $_POST['dbHost'] ) ? trim( $_POST['dbHost'] ) : 'localhost',
				'port' => !empty( $_POST['dbPort'] ) ? trim( $_POST['dbPort'] ) : '3306',
				'name' => !empty( $_POST['dbName'] ) ? trim( $_POST['dbName'] ) : '',
				'user' => !empty( $_POST['dbUsername'] ) ? trim( $_POST['dbUsername'] ) : '',
				'pass' => !empty( $_POST['dbPassword'] ) ? $_POST['dbPassword'] : '',
			);
			$admin = array(
				'user' => !empty( $_POST['adminUsername'] ) ? strtolower( trim( $_POST['adminUsername'] ) ) : 'admin',
				'pass' => !empty( $_POST['adminPassword'] ) ? $_POST['adminPassword'] : '',
			);
			if( '/' !== substr( $database['path'], 0, 1 ) ) {
				$database['path'] = __DIR__ . '/' . $database['path'];
			}
			$tmpArray = explode( '/', $database['path'] );
			$tmpValue = array_pop( $tmpArray );
			$database['path'] = realpath( implode( '/', $tmpArray ) ) . '/' . $tmpValue;
			$data['params']['dbType'] = htmlspecialchars( $database['type'] );
			$data['params']['dbPath'] = htmlspecialchars( $database['path'] );
			$data['params']['dbHost'] = htmlspecialchars( $database['host'] );
			$data['params']['dbPort'] = htmlspecialchars( $database['port'] );
			$data['params']['dbName'] = htmlspecialchars( $database['name'] );
			$data['params']['dbUsername'] = htmlspecialchars( $database['user'] );
			$data['params']['dbPassword'] = str_replace( '"', '&quot;', $database['pass'] );
			$data['params']['adminUsername'] = htmlspecialchars( $admin['user'] );
			$data['params']['adminPassword'] = str_replace( '"', '&quot;', $admin['pass'] );
			$data['params']['theme'] = ( ( isset( $_POST['theme'] ) && ( 'light' == $_POST['theme'] ) ) ? 'light' : 'dark' );
			if( 'install' == $action ) {
				if( preg_match( constant( 'VALIDATION-USERNAME' ), $admin['user'] ) ) {
					if( !empty( $admin['pass'] ) ) {
						$dsn = '';
						switch( $database['type'] ) {
							case 'mysql': {
								$dsn = 'mysql:host='
								. $database['host']
								. ';port=' . $database['port']
								. ';dbname=' . $database['name']
								. ';charset=utf8mb4';
								break;
							}
							case 'sqlite': {
								$dsn = 'sqlite:' . $database['path'];
							}
						}
						if( !empty( $dsn ) ) {
							$address = $admin['user'] . '@' . $serverAddress;
							$result = Install( $dsn, $dbUser, $dbPass, $address, $admin['pass'] );
							if( isset( $result['value'] ) && $result['value'] ) {
								$config = array(
									'db' => array(
										'dsn' => $dsn,
										'username' => $database['user'],
										'password' => $database['pass']
									),
									'theme' => $data['params']['theme']
								);
								file_put_contents(
									__DIR__ . '/config.php',
									'<?php' . "\n" . '$config = ' . var_export( $config, true ) . ';' . "\n"
								);
								$data['status'] = 302;
								$data['type'] = 'redirect';
							} else {
								$data['page'] = 'install';
								$data['title'] = 'wmail — Setup';
								$data['serverBase'] = $serverAddress;
								$data['error'] = isset( $result['error'] ) ? $result['error'] : 'Install failed.';
							}
						} else {
							$data['error'] = 'Invalid database type';
						}
					} else {
						$data['error'] = 'Missing admin password';
					}
				} else {
					$data['error'] = 'Missing admin username';
				}
			} else {
				if( !empty( $action ) ) {
					$data['error'] = 'Not installed';
				} else {
					$data['page'] = 'install';
					$data['title'] = 'wmail — Setup';
					$data['serverBase'] = $serverAddress;
				}
			}
		}
	}

	output:
	if( 'redirect' == $data['type'] ) {
		http_response_code( $data['status'] );
		header( 'Location: ' . ( empty( $data['location'] ) ? $_SERVER['SCRIPT_NAME'] : $data['location'] ) );
	} else if( 'json' == $data['type'] ) {
		http_response_code( $data['status'] );
		header( 'Content-Type: application/json' );
		echo ( isset( $data['value'] ) ? json_encode( $data['value'] ) : '{}' );
	} else if( 'binary' == $data['type'] ) {
		http_response_code( $data['status'] );
		header( 'Content-Type: application/octet-stream' );
		header( 'Content-Disposition: attachment; filename="' . $data['filename'] . '"' );
		echo $data['content'];
	} else {
		header( 'Content-Type: text/html; charset=utf-8' );
		$data['params']['title'] = isset( $data['title'] ) ? htmlspecialchars( $data['title'] ) : 'wmail';
		$data['params']['theme'] = isset( $config['theme'] ) ? $config['theme'] : 'light';
		$data['params']['serverBase'] = isset( $serverAddress ) ? $serverAddress : '';
		$data['params']['address'] = isset( $data['address'] ) ? htmlspecialchars( $data['address'] ) : '';
		$data['params']['error'] = isset( $data['error'] ) ? htmlspecialchars( $data['error'] ) : '';
		?><!DOCTYPE html>
				<html lang="en">

				<head>
					<meta charset="utf-8">
					<meta name="viewport" content="width=device-width, initial-scale=1">
					<title><?php echo $data['params']['title']; ?></title>
					<link rel="preconnect" href="https://fonts.googleapis.com">
					<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
					<link
						href="https://fonts.googleapis.com/css2?family=Spline+Sans+Mono:ital,wght@0,300..700;1,300..700&family=Work+Sans:ital,wght@0,100..900;1,100..900&display=swap"
						rel="stylesheet">
					<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/purecss@3.0.0/build/pure-min.css">
					<link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/purecss@3.0.0/build/grids-responsive-min.css">
					<style>
						/* ── Theme variables (dark-first) ───────────────────────────────────── */
						:root {
		<?php foreach( $colors[ 'dark' ] as $cssVar => $cssVal ) {
			?>                            --<?php echo "{$cssVar}: {$cssVal};"; ?>
		<?php } ?>
						}

						[data-theme="light"] {
		<?php foreach( $colors[ 'light' ] as $cssVar => $cssVal ) {
			?>                            --<?php echo "{$cssVar}: {$cssVal};"; ?>
		<?php } ?>
						}

						/* ── Global base ────────────────────────────────────────────────────── */
						*, *::before, *::after { box-sizing: border-box; }
						html, body { height: 100%; margin: 0; }
						body { font-family: 'Work Sans', sans-serif; background: var(--bg); color: var(--text); }
						a { color: var(--accent); }

						/* ── PureCSS global overrides ───────────────────────────────────────── */
						.pure-form input[type="text"],
						.pure-form input[type="number"],
						.pure-form input[type="password"],
						.pure-form input[type="date"],
						.pure-form input[type="time"],
						.pure-form input[type="file"],
						.pure-form select,
						.pure-form textarea {
							background: var(--input-bg);
							border-color: var(--input-border);
							color: var(--text);
						}
						.pure-form input[type="text"]:focus,
						.pure-form input[type="number"]:focus,
						.pure-form input[type="password"]:focus,
						.pure-form select:focus,
						.pure-form textarea:focus {
							border-color: var(--accent);
							box-shadow: 0 0 0 3px var(--accent-shadow);
							outline: none;
						}
						.pure-form input[type="checkbox"],
						.pure-form input[type="radio"] { accent-color: var(--accent); }
						.pure-form input:disabled,
						.pure-form select:disabled,
						.pure-form textarea:disabled { opacity: .45; cursor: not-allowed; background: var(--btn-bg); }
						.pure-button[disabled], .pure-button:disabled { opacity: .45; cursor: not-allowed; }
						.pure-button {
							background: var(--btn-bg);
							color: var(--btn-text);
						}
						.pure-button.pure-button-primary {
							background: var(--accent);
							color: var(--accent-text);
						}
						.pure-table {
							background: var(--panel);
						}
						.pure-table th {
							background: var(--panel);
							color: var(--text-muted);
							font-size: .7rem;
							text-transform: uppercase;
							letter-spacing: .06em;
						}
						.pure-table td {
							color: var(--text);
						}
						.pure-table-horizontal td,
						.pure-table-horizontal th {
							border-color: var(--border);
						}
						.pure-table tbody tr:hover {
							background: var(--row-hover);
						}
						.pure-table-striped tr:nth-child(odd) td  { background: var(--panel); }
						.pure-table-striped tr:nth-child(even) td { background: var(--btn-bg); }
						.pure-menu-link {
							color: var(--sidebar-text);
						}
						.pure-form fieldset {
							border: none;
							padding: 0;
							margin: 0 0 1.5rem;
						}
						.pure-form legend {
							font-size: .68rem;
							font-weight: 600;
							text-transform: uppercase;
							letter-spacing: .09em;
							padding-bottom: .5rem;
							border-bottom: 1px solid var(--border);
							width: 100%;
							margin-bottom: .875rem;
						}
						.pure-form-stacked label {
							font-size: .8rem;
							color: var(--text-muted);
						}

						/* ── Sidebar ────────────────────────────────────────────────────────── */
						#sidebar {
							font-family: "Spline Sans Mono", monospace;
							background: var(--sidebar-bg);
							min-height: 100vh;
							padding: 2.5rem 1.75rem;
							display: flex;
							flex-direction: column;
						}
						#sidebar .pure-menu-link { font-size: .85rem; padding: .55rem .25rem; }
						#sidebar .pure-menu-item:hover > .pure-menu-link { background: var(--sidebar-hover); color: var(--sidebar-text); }
						#sidebar .pure-menu-selected > .pure-menu-link { background: var(--sidebar-active); color: #fff; font-weight: 600; }
						.sidebar-brand { font-size: 1.2rem; font-weight: 700; color: var(--sidebar-brand); }
						.sidebar-proto { font-size: .68rem; color: var(--sidebar-alpha); letter-spacing: .1em; text-transform: uppercase; margin-top: .3rem; }
						.sidebar-tagline { font-size: .875rem; line-height: 1.7; color: var(--sidebar-text); margin-top: 2rem; }
						.sidebar-address { font-size: .7rem; color: var(--text-muted); word-break: break-all; margin: .75rem 0 .5rem; }
						.sidebar-sep { height: 1px; background: var(--sidebar-active); margin: 0 0 .25rem; }
						.sidebar-version { margin-top: auto; font-size: .8rem; }
						.sidebar-version a { color: var(--sidebar-alpha); }
						.sidebar-bottom { margin-top: auto; padding-top: 1rem; display: flex; flex-direction: column; gap: .5rem; }
						.sidebar-theme-radio, .sidebar-logout { width: 100%; padding: .4rem .7rem; border-radius: 4px; cursor: pointer; font-size: .78rem; text-align: left; font-family: "Spline Sans Mono", monospace; }
						.sidebar-theme-radio { display: block; background: var(--btn-bg); color: var(--btn-text); border: none; }
						.sidebar-theme-radio:has( input:checked ) { display: none; }
						.sidebar-theme-radio input { position: absolute; opacity: 0; pointer-events: none; }
						.theme-toggle { position: relative; display: inline-block; width: 48px; height: 24px; border-radius: 12px; background: var(--border); cursor: pointer; flex-shrink: 0; }
						.theme-toggle input { position: absolute; opacity: 0; }
						.theme-toggle::after { content: "🌙"; position: absolute; width: 20px; height: 20px; border-radius: 50%; background: var(--bg); top: 2px; left: 2px; transition: left 0.2s ease; text-align: center; line-height: 20px; font-size: 12px; }
						.theme-toggle:has( input:checked )::after { content: "☀️"; left: 26px; }
						.sidebar-logout { background: none; border: 1px solid var(--sidebar-active); color: var(--sidebar-text); }

						/* ── Clickable rows ─────────────────────────────────────────────────── */
						.clickable-row { cursor: pointer; }

						/* ── Message body ───────────────────────────────────────────────────── */
						.msg-body { white-space: pre-wrap; line-height: 1.7; font-size: .9rem; font-family: "Spline Sans Mono", monospace; }

						/* ── Danger button variant ──────────────────────────────────────────── */
						.pure-button-danger {
							background: none;
							border: 1px solid var(--danger);
							color: var(--danger);
						}
						.pure-button-danger:hover { background: var(--danger); color: #fff; }

						/* ── Monospace helper ───────────────────────────────────────────────── */
						.mono { font-family: "Spline Sans Mono", monospace; }

						/* ── Token highlight ────────────────────────────────────────────────── */
						.tok-highlight {
							background: var(--tok-hi-bg);
							border: 1px solid var(--tok-hi-border);
							word-break: break-all;
							line-height: 1.7;
						}

						/* ── Alert ──────────────────────────────────────────────────────────── */
						[role="alert"] { color: var(--danger); font-size: .82rem; margin: .5rem 0; }

						/* ── Spinner — 3-dot ellipsis ───────────────────────────────────────── */
						.spinner { display: inline-flex; gap: 4px; align-items: center; }
						.spinner span {
							width: 8px; height: 8px; border-radius: 50%;
							background: currentColor;
							animation: sp-bounce 0.6s infinite alternate;
						}
						.spinner span:nth-child(2) { animation-delay: 0.2s; }
						.spinner span:nth-child(3) { animation-delay: 0.4s; }
						@keyframes sp-bounce {
							from { opacity: 0.3; transform: scale(0.7); }
							to   { opacity: 1;   transform: scale(1);   }
						}

						/* ── Hamburger button ───────────────────────────────────────────────── */
						.hamburger {
							display: none;
							background: none; border: none; cursor: pointer;
							width: 28px; height: 20px; position: relative; padding: 0;
						}
						.hamburger span,
						.hamburger::before,
						.hamburger::after {
							display: block; position: absolute; left: 0; width: 100%;
							height: 3px; background: var(--sidebar-text);
							transition: opacity 0.3s ease-out, transform 0.3s ease-out;
						}
						.hamburger::before, .hamburger::after { content: ''; }
						.hamburger::before { top: 0; }
						.hamburger span { top: 50%; transform: translateY(-50%); }
						.hamburger::after { bottom: 0; }
						.hamburger.active::before { top: 50%; transform: translateY(-50%) rotate(45deg); }
						.hamburger.active span { opacity: 0; }
						.hamburger.active::after { bottom: auto; top: 50%; transform: translateY(-50%) rotate(-45deg); }

						/* ── Password dialog overlay ────────────────────────────────────────── */
						.password-overlay {
							position: fixed; top: 0; left: 0; right: 0; bottom: 0;
							background: rgba(0, 0, 0, .5);
							display: flex; align-items: center; justify-content: center;
							z-index: 1000;
						}

						/* ── Install page ──────────────────────────────────────────────────── */
						.mysql-fields { display: none; }
						.mysql-fields.on { display: block; }
						.sqlite-fields.hidden { display: none; }
						.hidden { display: none; }
						.field-hint { font-size: .8rem; color: var(--text-muted); margin: .25rem 0 .5rem; }
						.readonly-value { font-family: "Spline Sans Mono", monospace; font-size: .9rem; color: var(--text-muted); padding: .3rem 0; }
						.input-suffix-group { display: flex; align-items: center; gap: .4rem; }
						.input-suffix-group input { flex: 1; }
						.input-suffix { font-size: .85rem; color: var(--text-muted); white-space: nowrap; }

						/* ── Three-pane panels ─────────────────────────────────────────────── */
						#msg-view { display: none; }
						main.pane-open #msg-list { border-right: 1px solid var(--border); }
						main.pane-open #msg-view { display: inline-block; }

						/* ── Message rows (no PureCSS list-item equivalent) ────────────────── */
						.msg-row {
							padding: 0.5em 0.75em;
							border-bottom: 1px solid var(--border);
							cursor: pointer;
						}
						.msg-row:hover { background: var(--row-hover); }
						.msg-row.active { background: var(--sidebar-active); }
						.msg-row-sender {
							font-weight: 600;
							font-size: 0.85rem;
							white-space: nowrap;
							overflow: hidden;
							text-overflow: ellipsis;
						}
						.msg-row-subject-line {
							display: flex;
							justify-content: space-between;
							align-items: baseline;
							gap: 0.5em;
							font-size: 0.85rem;
							margin-top: 0.15em;
						}
						.msg-row-subject {
							white-space: nowrap;
							overflow: hidden;
							text-overflow: ellipsis;
							min-width: 0;
						}
						.msg-row-date {
							font-size: 0.78rem;
							color: var(--text-muted);
							white-space: nowrap;
							flex-shrink: 0;
						}

						/* Thread accents (color only — no layout) */
						.thread-count { color: var(--accent); font-weight: 600; }
						.thread-slash { color: var(--text-muted); margin: 0 0.2em; }
						.thread-original { color: var(--text-muted); }

						/* Narrow list: date moves above subject */
						main.pane-open .msg-row-subject-line {
							flex-direction: column-reverse;
							align-items: flex-start;
							gap: 0;
						}
						main.pane-open .msg-row-date { font-size: 0.72rem; }

						/* Thread children indented */
						.msg-row.thread-child { padding-left: 1.5em; }

						/* ── Pagination (no PureCSS component) ─────────────────────────────── */
						.pagination {
							display: flex;
							justify-content: center;
							gap: 0.5em;
							padding: 0.5em;
							border-top: 1px solid var(--border);
							align-items: center;
						}

						/* ── Action bar (just border — buttons are pure-button inline) ─────── */
						.action-bar {
							padding: 0.5em 0.75em;
							border-bottom: 1px solid var(--border);
						}
						.action-bar .pure-button { margin-right: 0.3em; margin-bottom: 0.3em; }

						/* ── Attachment label remove × (labels use pure-button) ────────────── */
						.att-remove {
							cursor: pointer;
							color: var(--danger);
							font-weight: bold;
							margin-left: 0.3em;
						}
						.att-remove:hover { opacity: 0.7; }

						/* ── Mobile responsive ──────────────────────────────────────────────── */
						@media (max-width: 767px) {
							.hamburger { display: block; position: fixed; top: 12px; left: 12px; z-index: 1002; }
							#sidebar {
								position: fixed; top: 0; left: 0; bottom: 0; width: 280px;
								transform: translateX(-100%); transition: transform 0.3s ease;
								z-index: 1001; overflow-y: auto; min-height: 0;
							}
							#sidebar.sidebar-open { transform: translateX(0); }
							.sidebar-backdrop {
								position: fixed; top: 0; left: 0; right: 0; bottom: 0;
								background: rgba(0, 0, 0, .4); z-index: 1000;
								display: none;
							}
							.sidebar-backdrop.active { display: block; }
							#sidebar + main { padding-top: 48px; }
							main.pane-open #msg-list { display: none; }
						}
					</style>
				</head>
				<body data-theme="<?php echo $data['params']['theme']; ?>">
					<button class="hamburger" id="hamburger" aria-label="Toggle navigation" aria-expanded="false"><span></span></button>
					<div class="sidebar-backdrop" id="sidebar-backdrop"></div>
					<div id="page" class="pure-g">
						<nav class="pure-u-1 pure-u-md-1-4" id="sidebar" role="navigation">
							<div>
								<div class="sidebar-brand">wmail</div>
								<div class="sidebar-proto">pronounced /ˈwiːmeɪl/, like "we-mail"</div>
								<div class="sidebar-tagline">An open, federated mail protocol.<br>Self-hosted, developer-friendly.</div>
		<?php if( 'app' == $data['page'] ) { ?>
									<div class="sidebar-address"><?php echo $data['params']['address']; ?></div>
									<div class="sidebar-sep"></div>
									<div class="pure-menu">
										<ul class="pure-menu-list">
											<li class="pure-menu-item" id="nav-inbox"><a href="#inbox" class="pure-menu-link">Inbox</a></li>
											<li class="pure-menu-item" id="nav-password"><a href="#password"
													class="pure-menu-link">Password</a></li>
											<li class="pure-menu-item" id="nav-tokens"><a href="#tokens" class="pure-menu-link">API
													Tokens</a></li>
			<?php if( in_array( $_SESSION['role'], array( 'admin', 'owner' ) ) ) { ?>
												<li class="pure-menu-item" id="nav-users"><a href="#users" class="pure-menu-link">Users</a></li>
												<li class="pure-menu-item" id="nav-queue"><a href="#queue" class="pure-menu-link">Queue</a></li>
			<?php } ?>
										</ul>
									</div>
		<?php } ?>
							</div>
		<?php if( 'app' == $data['page'] ) { ?>
								<div class="sidebar-bottom">
									<label class="sidebar-theme-radio"><input type="radio" name="app-theme" value="dark"> 🌙 Dark</label>
									<label class="sidebar-theme-radio"><input type="radio" name="app-theme" value="light"> ☀ Light</label>
									<form method="post" action="?action=logout" style="margin:0">
										<button type="submit" class="sidebar-logout">Logout</button>
									</form>
								</div>
		<?php } elseif( 'login' == $data['page'] ) { ?>
								<div class="pure-g" style="margin-top:auto;align-items:center">
									<div class="pure-u-3-5 sidebar-version"><a href="https://github.com/WebMailTransferProtocol/RFC" target="_blank">Based
											on RFC 1.7</a></div>
									<div class="pure-u-2-5" style="text-align:right">
										<label class="theme-toggle">
											<input type="checkbox">
										</label>
									</div>
								</div>
								<script>
									( () => {
										const saved = localStorage.getItem( 'wm_theme' );
										if( saved ) {
											document.body.setAttribute( 'data-theme', saved );
										}
										const cb = document.querySelector( '.theme-toggle input' );
										if( 'light' == document.body.getAttribute( 'data-theme' ) ) {
											cb.checked = true;
										}
										cb.addEventListener( 'change', function() {
											const theme = this.checked ? 'light' : 'dark';
											document.body.setAttribute( 'data-theme', theme );
											localStorage.setItem( 'wm_theme', theme );
										} );
									})();
								</script>
		<?php } else { ?>
								<div class="sidebar-version"><a href="https://github.com/WebMailTransferProtocol/RFC" target="_blank">Based
										on RFC 1.7</a></div>
		<?php } ?>
						</nav>
						<main class="pure-u-1 pure-u-md-3-4">
		<?php switch( $data['page'] ) {
			case 'install': ?>
									<div style="padding:1.5rem 2rem">
										<h1>First Setup</h1>
										<form method="post" action="?action=install" class="pure-form pure-form-stacked">
											<div class="pure-g">
												<div class="pure-u-1 pure-u-md-1-2" style="padding-right:1rem">
													<fieldset>
														<legend>Database</legend>
														<label>Type
															<select id="db-type" name="dbType" class="pure-input-1">
																<option value="sqlite" <?php echo 'sqlite' == $data['params']['dbType'] ? ' selected' : ''; ?>>SQLite</option>
																<option value="mysql" <?php echo 'mysql' == $data['params']['dbType'] ? ' selected' : ''; ?>>MySQL</option>
															</select>
														</label>
														<div id="sqlite-fields" class="sqlite-fields">
															<label>Database file path
																<input type="text" name="dbPath" class="pure-input-1"
																	value="<?php echo $data['params']['dbPath']; ?>" required>
															</label>
															<p class="field-hint">Storing the file inside the web root exposes it to direct download. If
																you cannot move it outside, protect it by adding to your
																<code>.htaccess</code>:<br><code>&lt;Files "wmtp.sqlite"&gt; Deny from all &lt;/Files&gt;</code>
															</p>
														</div>
														<div id="mysql-fields" class="mysql-fields">
															<label>Host <input type="text" name="host" value="<?php echo $data['params']['dbHost']; ?>"
																	class="pure-input-1"></label>
															<label>Port <input type="number" name="port"
																	value="<?php echo $data['params']['dbPort']; ?>" class="pure-input-1"></label>
															<label>Database <input type="text" name="database" class="pure-input-1"
																	value="<?php echo $data['params']['dbName']; ?>"></label>
															<label>Username <input type="text" name="dbUsername" class="pure-input-1"
																	value="<?php echo $data['params']['dbUsername']; ?>"></label>
															<label>Password <input type="password" name="dbPassword" class="pure-input-1"
																	value="<?php echo $data['params']['dbPassword']; ?>"></label>
														</div>
													</fieldset>
												</div>
												<div class="pure-u-1 pure-u-md-1-2" style="padding-left:1rem">
													<fieldset>
														<legend>Server</legend>
														<label>Server base</label>
														<div class="readonly-value"><?php echo $data['params']['serverBase']; ?></div>
													</fieldset>
													<fieldset>
														<legend>Admin account</legend>
														<label>Username</label>
														<div class="input-suffix-group">
															<input type="text" name="adminUsername" class="pure-input-1" placeholder="admin"
																value="<?php echo $data['params']['adminUsername']; ?>" required>
															<span class="input-suffix">@<?php echo $data['params']['serverBase']; ?></span>
														</div>
														<label>Password <input type="password" name="adminPassword" class="pure-input-1"
																value="<?php echo $data['params']['adminPassword']; ?>" required></label>
													</fieldset>
												</div>
											</div>
											<div class="pure-u-1">
												<fieldset>
													<legend>Default theme</legend>
													<div class="pure-g">
														<label class="pure-u-1-2"><input type="radio" name="theme" value="light" <?php echo 'light' == $data['params']['theme'] ? ' checked' : ''; ?>> Light</label>
														<label class="pure-u-1-2"><input type="radio" name="theme" value="dark" <?php echo 'dark' == $data['params']['theme'] ? ' checked' : ''; ?>> Dark</label>
													</div>
												</fieldset>
				<?php if( $data['params']['error'] ) { ?>
												<p class="err" style="display:block"><?php echo $data['params']['error']; ?></p>
			<?php } ?>
												<button type="submit" class="pure-button pure-button-primary pure-input-1">Install</button>
											</div>
										</form>
										<script>
											document.getElementById('db-type').addEventListener('change', function () {
												const isMysql = 'mysql' == this.value;
												document.getElementById('mysql-fields').className = 'mysql-fields' + (isMysql ? ' on' : '');
												document.getElementById('sqlite-fields').className = 'sqlite-fields' + (!isMysql ? '' : ' hidden');
												document.querySelector('#sqlite-fields input').required = !isMysql;
											});
											document.querySelectorAll( 'input[name="theme"]' ).forEach( ( r ) => {
												r.addEventListener( 'change', function() {
													document.body.setAttribute( 'data-theme', this.value );
												} );
											} );
											document.getElementById( 'db-type' ).dispatchEvent( new Event( 'change' ) );
											const checkedTheme = document.querySelector( 'input[name="theme"]:checked' );
											if( checkedTheme ) {
												document.body.setAttribute( 'data-theme', checkedTheme.value );
											}
										</script>
									</div>
				<?php break;
			case 'login': ?>
									<div class="pure-g"><div class="pure-u-1 pure-u-md-1-2 pure-u-lg-1-3" style="margin:3rem auto;padding:0 1rem">
										<h1>Sign in</h1>
										<form method="post" action="?action=login" class="pure-form pure-form-stacked">
											<input type="hidden" name="csrf" value="<?php echo $data['params']['csrf']; ?>">
											<label>Address <input type="text" name="address" class="pure-input-1" required></label>
											<label>Password <input type="password" name="password" class="pure-input-1" required></label>
				<?php if( $data['params']['error'] ) { ?>
												<p id="login-error"><?php echo $data['params']['error']; ?></p>
			<?php } ?>
											<button type="submit" class="pure-button pure-button-primary pure-input-1"
												style="margin-top:.75rem">Sign in</button>
										</form>
									</div></div>
				<?php break;
			case 'password_change': ?>
									<div class="pure-g"><div class="pure-u-1 pure-u-md-1-2 pure-u-lg-1-3" style="margin:3rem auto;padding:0 1rem">
										<h1>Change password</h1>
										<p style="margin-bottom:1.5rem;color:var(--text-muted)">You must change your password before continuing.
										</p>
										<form id="pw-change-form" class="pure-form pure-form-stacked">
											<label>New password <input type="password" name="password" class="pure-input-1" required></label>
											<label>Confirm password <input type="password" name="password_confirm" class="pure-input-1"
													required></label>
											<p id="pw-error" role="alert" style="color:var(--danger);font-size:.82rem;margin:.5rem 0;display:none"></p>
											<button type="submit" id="pw-submit" class="pure-button pure-button-primary pure-input-1"
												style="margin-top:.75rem">Change password</button>
										</form>
										<script>
( () => {
	const secret = <?php echo json_encode( isset( $data['params']['secret'] ) ? $data['params']['secret'] : '' ); ?>;
	const form = document.getElementById( 'pw-change-form' );
	const errorEl = document.getElementById( 'pw-error' );
	const submitBtn = document.getElementById( 'pw-submit' );
	form.addEventListener( 'submit', async ( e ) => {
		e.preventDefault();
		const p1 = form.password.value;
		const p2 = form.password_confirm.value;
		if( p1 === p2 ) {
			errorEl.style.display = 'none';
			submitBtn.disabled = true;
			submitBtn.textContent = 'Changing...';
			const ts = String( Math.floor( Date.now() / 1000 ) );
			try {
				const key = await crypto.subtle.importKey(
					'raw', new TextEncoder().encode( secret ),
					{ name: 'HMAC', hash: 'SHA-256' }, false, [ 'sign' ]
				);
				const sig = await crypto.subtle.sign( 'HMAC', key, new TextEncoder().encode( ts ) );
				const sigHex = Array.from( new Uint8Array( sig ) ).map( ( b ) => {
					return b.toString( 16 ).padStart( 2, '0' );
				} ).join( '' );
				const fd = new FormData();
				fd.append( 'password', p1 );
				fd.append( 'password_confirm', p2 );
				const r = await fetch( '?action=password_change', {
					method: 'POST',
					credentials: 'same-origin',
					headers: {
						'X-Csrf-Timestamp': ts,
						'X-Csrf-Signature': sigHex
					},
					body: fd
				} );
				const data = await r.json();
				if( data && data.result ) {
					location.reload();
				} else {
					errorEl.textContent = ( data && data.error ) ? data.error : 'Failed to change password.';
					errorEl.style.display = 'block';
					submitBtn.disabled = false;
					submitBtn.textContent = 'Change password';
				}
			} catch( ex ) {
				errorEl.textContent = 'Network error.';
				errorEl.style.display = 'block';
				submitBtn.disabled = false;
				submitBtn.textContent = 'Change password';
			}
		} else {
			errorEl.textContent = 'Passwords do not match.';
			errorEl.style.display = 'block';
		}
	} );
})();
										</script>
									</div>
								</div>
				<?php break;
			case 'app': ?>
									<div class="pure-g">
										<div id="msg-list" class="pure-u-1" aria-live="polite"></div>
										<div id="msg-view"></div>
									</div>
									<script>
( () => {
	// #region Config
	const SERVER_BASE = <?php echo json_encode( $data['params']['serverBase'] ); ?>;
	const USER_ADDRESS = <?php echo json_encode( isset( $data['address'] ) ? $data['address'] : '' ); ?>;
	const USER_ROLE = <?php echo json_encode( isset( $_SESSION['role'] ) ? $_SESSION['role'] : '' ); ?>;
	const CSRF_SECRET = <?php echo json_encode( isset( $data['params']['secret'] ) ? $data['params']['secret'] : '' ); ?>;
	// #endregion
	const DRAFT_AUTOSAVE = false;   // set true to enable compose draft persistence in localStorage
	let currentPage = 1;
	let inboxData = null;
	let selectedMessageId = null;
	let attachmentsList = [];   // { name, bytes?, size?, messageId?, attachmentId? }
	// Panel toggle helpers — encapsulate the PureCSS class juggling
	const OpenPane = () => {
		const mainEl = document.querySelector( 'main' );
		mainEl.classList.add( 'pane-open' );
		document.getElementById( 'msg-list' ).className = 'pure-u-1-5';
		document.getElementById( 'msg-view' ).className = 'pure-u-4-5';
	}
	const ClosePane = () => {
		const mainEl = document.querySelector( 'main' );
		mainEl.classList.remove( 'pane-open' );
		document.getElementById( 'msg-list' ).className = 'pure-u-1';
		document.getElementById( 'msg-view' ).className = '';
		document.getElementById( 'msg-view' ).innerHTML = '';
	}
	// #region Utilities
	const esc = ( s ) => {
		return ( s ? String( s ).replace( /&/g, '&amp;' ).replace( /</g, '&lt;' ).replace( />/g, '&gt;' ).replace( /"/g, '&quot;' ) : '' );
	};

	const BytesToHex = ( buf ) => Array.from( new Uint8Array( buf ) ).map( ( b ) => b.toString( 16 ).padStart( 2, '0' ) ).join( '' );

	const tmpl = ( () => {
		const cache = {};
		const compile = s => obj => {
			const k = Object.keys( obj ),
			v = Object.values( obj );
			return Function( ...k, "let out=`" + s
				.replace( /`/g, "\\`" )
				.replace( /[\r\t\n]/g, " " )
				.replace( /<%=([\s\S]+?)%>/g, "${$1}" )
				.replace( /<%([ \s\S]+?)%>/g, "`; $1 out+=`" ) +
				"`;return out" )( ...v );
		};
		return ( s, d ) => {
			const fn = cache[ s ] ||= compile( s );
			return d ? fn( d ) : fn;
		};
	} )();

	const GenerateUUIDv6 = () => {
		const gregorianOffset = 122192928000000000n;
		const ts = BigInt( Date.now() ) * 10000n + gregorianOffset;
		const timeHigh = Number( ( ts >> 28n ) & 0xFFFFFFFFn );
		const timeMid = Number( ( ts >> 12n ) & 0xFFFFn );
		const timeLow = Number( ts & 0xFFFn );
		const rand = crypto.getRandomValues( new Uint8Array( 8 ) );
		rand[ 0 ] = ( rand[ 0 ] & 0x3F ) | 0x80;
		const hex = BytesToHex( rand );
		return timeHigh.toString( 16 ).padStart( 8, '0' ) + '-' +
			timeMid.toString( 16 ).padStart( 4, '0' ) + '-' +
			( 0x6000 | timeLow ).toString( 16 ).padStart( 4, '0' ) + '-' +
			hex.slice( 0, 4 ) + '-' + hex.slice( 4 );
	}

	const ToBase64Url = ( bytes ) => {
		let bin = '';
		for( const b of bytes ) {
			bin += String.fromCharCode( b );
		}
		return btoa( bin ).replace( /\+/g, '-' ).replace( /\//g, '_' ).replace( /=/g, '' );
	}

	const HmacSha512 = async ( keyStr, message ) => {
		const enc = new TextEncoder();
		const key = await crypto.subtle.importKey(
			'raw', enc.encode( keyStr ),
			{ name: 'HMAC', hash: 'SHA-512' },
			false, [ 'sign' ]
		);
		const sig = await crypto.subtle.sign( 'HMAC', key, enc.encode( message ) );
		return BytesToHex( sig );
	}

	const HmacSha256 = async ( keyStr, message ) => {
		const enc = new TextEncoder();
		const key = await crypto.subtle.importKey(
			'raw', enc.encode( keyStr ),
			{ name: 'HMAC', hash: 'SHA-256' },
			false, [ 'sign' ]
		);
		const sig = await crypto.subtle.sign( 'HMAC', key, enc.encode( message ) );
		return BytesToHex( sig );
	}
	// #endregion

	// #region Api
	const Api = {
		_fetch: async ( action, opts, parser, networkErrorMsg, showHttpErrors ) => {
			let returnValue = null;
			try {
				const r = await fetch( '?action=' + action, opts );
				if( 401 == r.status ) {
					location.href = '?';
				} else if( showHttpErrors && !r.ok ) {
					App.ShowError( 'Request failed (' + r.status + ').' );
				} else {
					returnValue = await parser( r );
				}
			} catch( e ) {
				App.ShowError( networkErrorMsg );
			}
			return returnValue;
		},

		Get: async ( action ) => Api._fetch( action, { credentials: 'same-origin' }, ( r ) => r.json(), 'Network error.', false ),

		Post: async ( action, body ) => {
			const ts = String( Math.floor( Date.now() / 1000 ) );
			const sig = await HmacSha256( CSRF_SECRET, ts );
			const opts = {
				method: 'POST',
				credentials: 'same-origin',
				headers: {
					'X-Csrf-Timestamp': ts,
					'X-Csrf-Signature': sig,
				},
			};
			if( body ) {
				const fd = new FormData();
				for( const [ key, value ] of Object.entries( body ) ) {
					if( null != value ) {
						fd.append( key, value );
					}
				}
				opts.body = fd;
			}
			return Api._fetch( action, opts, ( r ) => r.json(), 'Network error.', true );
		},

		Binary: async ( action ) => Api._fetch( action, { credentials: 'same-origin' }, ( r ) => r.blob(), 'Download failed.', false ),
	};
	// #endregion

	// #region Templates
	const templates = {
		loading: '<div style="padding:3rem;text-align:center"><span class="spinner"><span></span><span></span><span></span></span></div>',
		inbox: `
	<div class="msg-list-header pure-g">
		<div class="pure-u-1-2"><h2 class="mono">Inbox</h2></div>
		<div class="pure-u-1-2" style="text-align:right"><button class="pure-button pure-button-primary" data-action="compose-new" style="font-size:.83rem">Compose</button></div>
	</div>
	<% if( !threads.length ) { %>
		<p style="padding:3rem;text-align:center;color:var(--text-muted)">Your inbox is empty.</p>
	<% } else { %>
		<% for( let iL1 = 0, cL1 = threads.length; iL1 < cL1; iL1++ ) { const t = threads[ iL1 ]; %>
			<% if( t.threadId ) { %>
				<div class="msg-row" data-action="open-thread" data-thread-id="<%= esc( t.threadId ) %>">
					<div class="msg-row-sender"><%= esc( t.sender ) %></div>
					<div class="msg-row-subject-line">
						<span class="msg-row-subject"><%= esc( t.subject || '(no subject)' ) %> <span class="thread-count">(<%= t.count %>)</span></span>
						<span class="msg-row-date"><%= esc( ( t.messageDate || '' ).slice( 0, 16 ) ) %></span>
					</div>
				</div>
			<% } else { %>
				<div class="msg-row" data-action="open-message" data-id="<%= esc( t.messageId ) %>">
					<div class="msg-row-sender"><%= esc( t.sender ) %></div>
					<div class="msg-row-subject-line">
						<span class="msg-row-subject"><%= esc( t.subject || '(no subject)' ) %></span>
						<span class="msg-row-date"><%= esc( ( t.messageDate || '' ).slice( 0, 16 ) ) %></span>
					</div>
				</div>
			<% } %>
		<% } %>
	<% } %>
	<div class="pagination">
		<% if( 1 < page ) { %>
			<button class="pure-button" data-action="page-prev" style="font-size:.83rem">&larr;</button>
		<% } %>
		<span><%= page %></span>
		<% if( hasMore ) { %>
			<button class="pure-button" data-action="page-next" style="font-size:.83rem">&rarr;</button>
		<% } %>
	</div>`,
		message: `
	<div class="action-bar">
		<button class="pure-button" data-action="back" style="font-size:.83rem">&#8592; Back</button>
		<button class="pure-button" data-action="reply" style="font-size:.83rem">Reply</button>
		<button class="pure-button" data-action="reply-all" style="font-size:.83rem">Reply All</button>
		<button class="pure-button" data-action="forward" style="font-size:.83rem">Forward</button>
		<span style="margin-left:auto"><button class="pure-button pure-button-danger" data-action="delete-message" data-id="<%= esc( msg.messageId ) %>" style="font-size:.83rem">Delete</button></span>
	</div>
	<div style="padding:1.5rem">
		<div style="padding-bottom:1rem;margin-bottom:1rem;border-bottom:1px solid var(--border)">
			<p style="margin:.25rem 0;font-size:.875rem"><b class="mono" style="display:inline-block;width:60px;color:var(--text-muted);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em">From</b> <%= esc( msg.sender ) %></p>
			<p style="margin:.25rem 0;font-size:.875rem"><b class="mono" style="display:inline-block;width:60px;color:var(--text-muted);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em">To</b> <%= esc( ( msg.to || [] ).join( ', ' ) ) %></p>
			<% if( msg.cc && msg.cc.length ) { %>
				<p style="margin:.25rem 0;font-size:.875rem"><b class="mono" style="display:inline-block;width:60px;color:var(--text-muted);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em">CC</b> <%= esc( msg.cc.join( ', ' ) ) %></p>
			<% } %>
			<p style="margin:.25rem 0;font-size:.875rem"><b class="mono" style="display:inline-block;width:60px;color:var(--text-muted);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em">Date</b> <%= esc( msg.messageDate ) %></p>
			<p style="margin:.25rem 0;font-size:.875rem"><b class="mono" style="display:inline-block;width:60px;color:var(--text-muted);font-size:.7rem;font-weight:600;text-transform:uppercase;letter-spacing:.06em">Subject</b> <%= esc( msg.subject || '(no subject)' ) %></p>
		</div>
		<div class="msg-body"><%= esc( msg.content || '' ) %></div>
		<% if( msg.attachments && msg.attachments.length ) { %>
			<div style="margin-top:1.25rem;padding-top:1rem;border-top:1px solid var(--border)">
				<p class="mono" style="margin:0 0 .6rem;font-size:.7rem;color:var(--text-muted);font-weight:600;text-transform:uppercase;letter-spacing:.07em">Attachments</p>
				<% for( let iL1 = 0, cL1 = msg.attachments.length; iL1 < cL1; iL1++ ) { const filename = msg.attachments[ iL1 ]; %>
					<button class="pure-button" data-action="download" data-fn="<%= esc( filename ) %>" data-mid="<%= esc( msg.messageId ) %>" style="margin-right:.4rem;margin-bottom:.4rem;font-size:.8rem"><%= esc( filename ) %></button>
				<% } %>
			</div>
		<% } %>
	</div>
	<div id="reply-area"></div>`,
		compose: `
		<div style="padding:1rem">
			<form id="compose-form" class="pure-form pure-form-stacked">
				<input type="hidden" id="compose-in-reply-to" value="">
				<input type="hidden" id="compose-thread-id" value="">
				<label>From <span style="font-size:.9rem"><%= esc( userAddress ) %></span></label>
				<label>To <input type="text" name="to" class="pure-input-1" placeholder="recipient@server.base" required></label>
				<label>CC <input type="text" name="cc" class="pure-input-1" placeholder="optional"></label>
				<label>BCC <input type="text" name="bcc" class="pure-input-1" placeholder="optional"></label>
				<label>Subject <input type="text" name="subject" class="pure-input-1"></label>
				<label>Message <textarea name="content" class="pure-input-1 mono" style="min-height:180px;resize:vertical"></textarea></label>
				<div id="attachment-labels" class="attachment-labels"></div>
				<div style="margin-top:.5em">
					<button type="button" class="pure-button" data-action="add-attachment" style="font-size:.83rem">Attach file</button>
					<input type="file" id="file-picker" multiple style="display:none">
				</div>
				<p id="cstatus" role="status" style="display:none;margin:.5rem 0;font-size:.83rem"></p>
				<div style="margin-top:.75em;display:flex;gap:.4em">
					<button type="submit" class="pure-button pure-button-primary">Send</button>
					<button type="button" class="pure-button" data-action="cancel-compose">Cancel</button>
				</div>
			</form>
		</div>`,
		password: `
	<div style="padding:1rem;max-width:400px">
		<h2 class="mono" style="font-size:1rem;font-weight:600;margin:0 0 1.25rem">Change Password</h2>
		<form id="password-form" class="pure-form pure-form-stacked">
			<label>New password <input type="password" name="password" class="pure-input-1" required></label>
			<label>Confirm password <input type="password" name="password_confirm" class="pure-input-1" required></label>
			<p id="pw-error" role="alert" style="color:var(--danger);font-size:.82rem;margin:.5rem 0;display:none"></p>
			<button type="submit" class="pure-button pure-button-primary" style="margin-top:.75rem">Change password</button>
		</form>
	</div>`,
		tokens: `
		<h2 class="mono" style="font-size:1rem;font-weight:600;margin:0 0 1.25rem">API Tokens</h2>
		<% if( newToken ) { %>
			<div class="tok-highlight mono" style="padding:1.5rem;border-radius:4px;margin-bottom:1rem;font-size:.83rem">
				<strong style="display:block;font-family:'Work Sans',sans-serif;margin-bottom:.5rem">Token created — copy the secret now, it will not be shown again.</strong>
				ID: <%= esc( newToken.publicId ) %><br>Secret: <%= esc( newToken.secret ) %>
			</div>
		<% } %>
		<div style="background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:1rem;margin-bottom:1rem">
			<div class="pure-form" style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap">
				<input type="text" id="new-tok-name" placeholder="Token name" style="flex:1;min-width:120px">
				<input type="date" id="new-tok-date" value="<%= esc( defDate ) %>">
				<input type="time" id="new-tok-time" value="00:00">
				<label style="white-space:nowrap;font-size:.82rem"><input type="checkbox" id="new-tok-noexpiry"> No expiry</label>
				<button class="pure-button pure-button-primary" data-action="create-token">Create</button>
			</div>
		</div>
		<table class="pure-table pure-table-horizontal" style="width:100%">
			<thead><tr><th>Name</th><th>Created</th><th>Expires</th><th></th></tr></thead>
			<tbody>
				<% for( let iL1 = 0, cL1 = tokens.length; iL1 < cL1; iL1++ ) { const t = tokens[ iL1 ]; %>
					<tr>
						<td><%= esc( t.name ) %></td>
						<td><%= esc( ( t.createdAt || '' ).slice( 0, 10 ) ) %></td>
						<td><%= esc( t.expireAt ? t.expireAt.slice( 0, 10 ) : 'Never' ) %></td>
						<td><button class="pure-button pure-button-danger" data-action="delete-token" data-id="<%= esc( t.publicId ) %>">Delete</button></td>
					</tr>
				<% } %>
				<% if( !tokens.length ) { %>
					<tr><td colspan="4" style="text-align:center;color:var(--text-muted)">No API tokens yet.</td></tr>
				<% } %>
			</tbody>
		</table>`,
		users: `
		<h2 class="mono" style="font-size:1rem;font-weight:600;margin:0 0 1.25rem">Users</h2>
		<% if( canCreate ) { %>
			<div style="background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:1rem;margin-bottom:1rem">
				<form id="user-create-form" class="pure-form" style="display:flex;gap:.6rem;align-items:center;flex-wrap:wrap">
					<input type="text" name="username" placeholder="username" style="flex:1;min-width:120px">
					<% if( isOwner ) { %>
						<select name="role"><option value="user">user</option><option value="admin">admin</option></select>
					<% } %>
					<input type="password" name="password" placeholder="password" style="flex:1;min-width:120px">
					<button type="submit" class="pure-button pure-button-primary">Add User</button>
				</form>
			</div>
		<% } %>
		<table class="pure-table pure-table-horizontal" style="width:100%">
			<thead><tr><th>Address</th><th>Role</th><th></th></tr></thead>
			<tbody>
				<% for( let iL1 = 0, cL1 = users.length; iL1 < cL1; iL1++ ) { const u = users[ iL1 ]; %>
					<tr>
						<td><%= esc( u.address ) %></td>
						<td><%= esc( u.role ) %></td>
						<td>
							<% if( canManipulate( u.role ) ) { %>
								<button class="pure-button" data-action="reset-password" data-addr="<%= esc( u.address ) %>" style="margin-right:.3rem">Reset password</button>
								<button class="pure-button pure-button-danger" data-action="delete-user" data-addr="<%= esc( u.address ) %>">Delete</button>
							<% } %>
						</td>
					</tr>
				<% } %>
				<% if( !users.length ) { %>
					<tr><td colspan="3" style="text-align:center;color:var(--text-muted)">No users.</td></tr>
				<% } %>
			</tbody>
		</table>`,
		queue: `
		<h2 class="mono" style="font-size:1rem;font-weight:600;margin:0 0 1.25rem">Delivery Queue</h2>
		<table class="pure-table pure-table-horizontal" style="width:100%">
			<thead><tr><th>ID</th><th>Sender</th><th>Subject</th><th>Recipient</th><th>Date</th><th>Last Attempt</th></tr></thead>
			<tbody>
				<% for( let iL1 = 0, cL1 = entries.length; iL1 < cL1; iL1++ ) { const e = entries[ iL1 ]; %>
					<tr>
						<td class="mono" style="font-size:.8rem"><%= esc( e.messageId.substring( 0, 8 ) ) %></td>
						<td><%= esc( e.sender ) %></td>
						<td><%= esc( e.subject || '(no subject)' ) %></td>
						<td><%= esc( e.recipient ) %></td>
						<td><%= esc( new Date( e.messageDate ).toLocaleString() ) %></td>
						<td><%= e.lastAttempt ? esc( new Date( e.lastAttempt / 1000 ).toLocaleString() ) : 'Pending' %></td>
					</tr>
				<% } %>
				<% if( !entries.length ) { %>
					<tr><td colspan="6" style="text-align:center;color:var(--text-muted)">No pending deliveries.</td></tr>
				<% } %>
			</tbody>
		</table>`,
	};
	// #endregion

	// #region Views
	const Views = {
		Inbox: async ( page ) => {
			const container = document.getElementById( 'msg-list' );
			container.innerHTML = templates.loading;
			const fetchPage = page || currentPage;
			const data = await Api.Get( 'messages&page=' + fetchPage );
			if( data ) {
				inboxData = data;
				currentPage = data.page;
				container.innerHTML = tmpl( templates.inbox, {
					threads: data.threads,
					page: data.page,
					hasMore: data.hasMore,
					esc: esc
				} );
				if( !selectedMessageId ) {
					ClosePane();
				}
			}
		},
		Message: async ( messageId ) => {
			const viewContainer = document.getElementById( 'msg-view' );
			viewContainer.innerHTML = templates.loading;
			OpenPane();
			const msg = await Api.Get( 'message&messageId=' + encodeURIComponent( messageId ) );
			if( msg ) {
				selectedMessageId = messageId;
				viewContainer.innerHTML = tmpl( templates.message, { msg: msg, esc: esc } );
				for( const row of document.querySelectorAll( '.msg-row' ) ) {
					row.classList.remove( 'active' );
				}
				const activeRow = document.querySelector( '.msg-row[data-id="' + messageId + '"]' );
				if( activeRow ) {
					activeRow.classList.add( 'active' );
				}
			}
		},

		Compose: ( options ) => {
			const opts = options || {};
			const isInline = !!opts.inline;
			let container = isInline ? document.getElementById( 'reply-area' ) : document.getElementById( 'msg-view' );

			if( container ) {
				container.innerHTML = tmpl( templates.compose, { userAddress: USER_ADDRESS, esc: esc } );
				if( isInline ) {
					container.scrollIntoView( { behavior: 'smooth' } );
				} else {
					OpenPane();
				}
				attachmentsList = [];

				if( opts.to ) { document.querySelector( '#compose-form [name="to"]' ).value = opts.to; }
				if( opts.cc ) { document.querySelector( '#compose-form [name="cc"]' ).value = opts.cc; }
				if( opts.subject ) { document.querySelector( '#compose-form [name="subject"]' ).value = opts.subject; }
				if( opts.content ) { document.querySelector( '#compose-form [name="content"]' ).value = opts.content; }
				if( opts.inReplyTo ) { document.getElementById( 'compose-in-reply-to' ).value = opts.inReplyTo; }
				if( opts.threadId ) { document.getElementById( 'compose-thread-id' ).value = opts.threadId; }

				if( opts.attachments ) {
					for( const attachment of opts.attachments ) {
						attachmentsList.push( {
							name: attachment.filename,
							bytes: attachment.bytes,
							size: attachment.size,
						} );
					}
					RenderAttachmentLabels();
				}
				const form = document.getElementById( 'compose-form' );
				if( DRAFT_AUTOSAVE && !isInline && !opts.to && !opts.subject ) {
					const saved = localStorage.getItem( 'wm_compose' );
					if( saved ) {
						try {
							const d = JSON.parse( saved );
							if( d.to ) {
								form.to.value = d.to;
							}
							if( d.cc ) {
								form.cc.value = d.cc;
							}
							if( d.bcc ) {
								form.bcc.value = d.bcc;
							}
							if( d.subject ) {
								form.subject.value = d.subject;
							}
							if( d.content ) {
								form.content.value = d.content;
							}
						} catch( e ) { localStorage.removeItem( 'wm_compose' ); }
					}
					const saveToStorage = () => {
						localStorage.setItem( 'wm_compose', JSON.stringify( {
							to: form.to.value,
							cc: form.cc.value,
							bcc: form.bcc.value,
							subject: form.subject.value,
							content: form.content.value
						} ) );
					};
					form.addEventListener( 'input', saveToStorage );
				}
			}
		},
		Password: () => {
			ClosePane();
			const viewContainer = document.getElementById( 'msg-list' );
			viewContainer.innerHTML = tmpl( templates.password, {} );
			const form = document.getElementById( 'password-form' );
			const errorEl = document.getElementById( 'pw-error' );
			form.addEventListener( 'submit', async ( e ) => {
				e.preventDefault();
				const newPw = form.password.value;
				const confirmPw = form.password_confirm.value;
				if( newPw === confirmPw ) {
					errorEl.style.display = 'none';
					const btn = form.querySelector( 'button[type="submit"]' );
					btn.disabled = true;
					btn.textContent = 'Changing...';
					const data = await Api.Post( 'password_change', { password: newPw, password_confirm: confirmPw } );
					if( data && data.result ) {
						viewContainer.innerHTML = '<div style="padding:1rem"><p style="color:var(--success)">Password changed successfully.</p></div>';
					} else {
						errorEl.textContent = ( data && data.error ) ? data.error : 'Failed to change password.';
						errorEl.style.display = 'block';
						btn.disabled = false;
						btn.textContent = 'Change password';
					}
				} else {
					errorEl.textContent = 'Passwords do not match.';
					errorEl.style.display = 'block';
				}
			} );
		},
		Tokens: async ( newToken ) => {
			ClosePane();
			const viewContainer = document.getElementById( 'msg-list' );
			viewContainer.innerHTML = templates.loading;
			const tokens = await Api.Get( 'tokens' );
			if( tokens ) {
				const defDate = new Date( Date.now() + 30 * 86400000 );
				const defDateStr = defDate.toISOString().slice( 0, 10 );
				viewContainer.innerHTML = tmpl( templates.tokens, { tokens: tokens, newToken: newToken || null, defDate: defDateStr, esc: esc } );
			}
		},
		Users: async () => {
			ClosePane();
			const viewContainer = document.getElementById( 'msg-list' );
			viewContainer.innerHTML = templates.loading;
			const users = await Api.Get( 'users' );
			if( users ) {
				const isOwner = 'owner' == USER_ROLE;
				const canCreate = isOwner || 'admin' == USER_ROLE;
				const roles = { owner: 3, admin: 2, user: 1 };
				const actorLevel = roles[ USER_ROLE ] || 0;
				const canManipulate = ( role ) => {
					return actorLevel > ( roles[ role ] || 0 );
				};
				viewContainer.innerHTML = tmpl( templates.users, { users: users, isOwner: isOwner, canCreate: canCreate, canManipulate: canManipulate, esc: esc } );
			}
		},

		Queue: async () => {
			ClosePane();
			const viewContainer = document.getElementById( 'msg-list' );
			viewContainer.innerHTML = templates.loading;
			const entries = await Api.Get( 'queue' );
			if( entries ) {
				viewContainer.innerHTML = tmpl( templates.queue, { entries: entries, esc: esc } );
			}
		},
	};
	// #endregion

	const RenderAttachmentLabels = () => {
		const container = document.getElementById( 'attachment-labels' );
		if( container ) {
			let html = '';
			const cL1 = attachmentsList.length;
			for( let iL1 = 0; iL1 < cL1; iL1++ ) {
				const att = attachmentsList[ iL1 ];
				html += '<button type="button" class="pure-button" style="font-size:.8rem;margin-right:.3em;margin-bottom:.3em">'
					+ esc( att.name ) + ( att.size ? ' (' + att.size + ' bytes)' : '' )
					+ ' <span class="att-remove" data-action="remove-attachment" data-att-index="' + iL1 + '">&times;</span>'
					+ '</button>';
			}
			container.innerHTML = html;
		}
	}

	// #region Router + Events
	const App = {
		confirmTimers: {},

		Init: () => {
			// Theme setup
			const savedTheme = localStorage.getItem( 'wm_theme' );
			if( savedTheme ) {
				document.body.setAttribute( 'data-theme', savedTheme );
			}
			const currentTheme = document.body.getAttribute( 'data-theme' );
			const activeRadio = document.querySelector( 'input[name="app-theme"][value="' + currentTheme + '"]' );
			if( activeRadio ) {
				activeRadio.checked = true;
			}
			document.querySelectorAll( 'input[name="app-theme"]' ).forEach( ( r ) => {
				r.addEventListener( 'change', function() {
					document.body.setAttribute( 'data-theme', this.value );
					localStorage.setItem( 'wm_theme', this.value );
				} );
			} );

			// Hamburger + backdrop
			const hamburger = document.getElementById( 'hamburger' );
			const sidebar = document.getElementById( 'sidebar' );
			const backdrop = document.getElementById( 'sidebar-backdrop' );
			if( hamburger ) {
				hamburger.addEventListener( 'click', () => {
					const isOpen = sidebar.classList.toggle( 'sidebar-open' );
					hamburger.classList.toggle( 'active', isOpen );
					hamburger.setAttribute( 'aria-expanded', String( isOpen ) );
					backdrop.classList.toggle( 'active', isOpen );
				} );
				backdrop.addEventListener( 'click', () => {
					sidebar.classList.remove( 'sidebar-open' );
					hamburger.classList.remove( 'active' );
					hamburger.setAttribute( 'aria-expanded', 'false' );
					backdrop.classList.remove( 'active' );
				} );
				sidebar.addEventListener( 'click', ( e ) => {
					const link = e.target.closest( '.pure-menu-link' );
					if( link ) {
						sidebar.classList.remove( 'sidebar-open' );
						hamburger.classList.remove( 'active' );
						hamburger.setAttribute( 'aria-expanded', 'false' );
						backdrop.classList.remove( 'active' );
					}
				} );
			}

			// Hash routing
			window.addEventListener( 'hashchange', () => { App.Route(); } );

			// Event delegation — clicks on <main>
			const mainEl = document.querySelector( 'main' );
			mainEl.addEventListener( 'click', ( e ) => {
				const target = e.target.closest( '[data-action]' );
				if( target ) {
					App.HandleAction( target.getAttribute( 'data-action' ), target, e );
				}
			} );

			// Form submit delegation on <main>
			mainEl.addEventListener( 'submit', ( e ) => {
				if( 'compose-form' == e.target.id ) {
					e.preventDefault();
					App.SubmitCompose( e.target );
				} else if( 'user-create-form' == e.target.id ) {
					e.preventDefault();
					App.CreateUser( e.target );
				}
			} );

			App.Route();
		},

		Route: async () => {
			const hash = location.hash || '#inbox';
			for( const item of document.querySelectorAll( '#sidebar .pure-menu-item' ) ) {
				const link = item.querySelector( '.pure-menu-link' );
				if( link ) {
					const isActive = link.getAttribute( 'href' ) == hash.split( '/' )[ 0 ];
					item.classList.toggle( 'pure-menu-selected', isActive );
					link.setAttribute( 'aria-current', isActive ? 'page' : 'false' );
				}
			}
			switch( hash ) {
				case '#inbox': {
					selectedMessageId = null;
					Views.Inbox();
					break;
				}
				case '#password': {
					Views.Password();
					break;
				}
				case '#tokens': {
					Views.Tokens();
					break;
				}
				case '#users': {
					Views.Users();
					break;
				}
				case '#queue': {
					Views.Queue();
					break;
				}
				default: {
					if( 0 === hash.indexOf( '#message/' ) ) {
						const msgId = hash.slice( 9 );
						selectedMessageId = msgId;
						if( !inboxData ) {
							await Views.Inbox();
						}
						Views.Message( msgId );
					} else {
						selectedMessageId = null;
						Views.Inbox();
					}
				}
			}
		},
		ShowError: ( msg ) => {
			const mainEl = document.querySelector( 'main' );
			const el = document.getElementById( mainEl.classList.contains( 'pane-open' ) ? 'msg-view' : 'msg-list' );
			if( el ) {
				const div = document.createElement( 'div' );
				div.setAttribute( 'role', 'alert' );
				div.textContent = msg;
				el.insertBefore( div, el.firstChild );
			}
		},
		HandleAction: async ( action, target, e ) => {
			switch( action ) {
			case 'open-message': {
				location.hash = '#message/' + target.getAttribute( 'data-id' );
				break;
			}
			case 'open-thread': {
				const threadId = target.getAttribute( 'data-thread-id' );
				const children = document.querySelectorAll( '.thread-child[data-thread-id="' + threadId + '"]' );
				if( children.length ) {
					const isExpanded = !children[ 0 ].classList.contains( 'hidden' );
					for( const child of children ) {
						child.classList.toggle( 'hidden', isExpanded );
					}
				} else {
					const data = await Api.Get( 'thread&threadId=' + encodeURIComponent( threadId ) );
					if( data && data.messages && data.messages.length ) {
						let html = '';
						for( const m of data.messages ) {
							html += '<div class="msg-row thread-child" data-action="open-message" data-id="' + esc( m.messageId ) + '" data-thread-id="' + esc( threadId ) + '">'
								+ '<div class="msg-row-sender">' + esc( m.sender ) + '</div>'
								+ '<div class="msg-row-subject-line">'
								+ '<span class="msg-row-subject">' + esc( m.subject || '(no subject)' ) + '</span>'
								+ '<span class="msg-row-date">' + esc( ( m.messageDate || '' ).slice( 0, 16 ) ) + '</span>'
								+ '</div>'
								+ '</div>';
						}
						target.insertAdjacentHTML( 'afterend', html );
					}
				}
				break;
			}
			case 'compose-new': {
				selectedMessageId = null;
				Views.Compose();
				break;
			}
			case 'reply':
			case 'reply-all': {
				if( selectedMessageId ) {
					const msg = await Api.Get( 'message&messageId=' + encodeURIComponent( selectedMessageId ) );
					if( msg ) {
						let subject = msg.subject || '';
						if( 0 !== subject.indexOf( 'RE: ' ) ) {
							subject = 'RE: ' + subject;
						}
						const quoted = '> ' + ( msg.content || '' ).replace( /\n/g, '\n> ' );
						const opts = {
							to: msg.sender,
							subject: subject,
							content: '\n\n' + quoted,
							inReplyTo: msg.messageId,
							threadId: msg.threadId || msg.messageId
						};
						if( 'reply-all' == action ) {
							const allTo = [ msg.sender ];
							if( msg.to && msg.to.length ) {
								for( const addr of msg.to ) {
									if( ( addr !== USER_ADDRESS ) && ( -1 === allTo.indexOf( addr ) ) ) {
										allTo.push( addr );
									}
								}
							}
							opts.to = allTo.join( ', ' );
							if( msg.cc && msg.cc.length ) {
								opts.cc = msg.cc.join( ', ' );
							}
						}
						opts.inline = true;
						Views.Compose( opts );
					}
				}
				break;
			}
			case 'forward': {
				if( selectedMessageId ) {
					const msg = await Api.Get( 'message&messageId=' + encodeURIComponent( selectedMessageId ) );
					if( msg ) {
						let subject = msg.subject || '';
						if( 0 !== subject.indexOf( 'FW: ' ) ) {
							subject = 'FW: ' + subject;
						}
						const fwdBody = '\n\n---------- Forwarded message ----------\n'
							+ 'From: ' + msg.sender + '\n'
							+ 'Date: ' + msg.messageDate + '\n'
							+ 'Subject: ' + ( msg.subject || '' ) + '\n\n'
							+ ( msg.content || '' );
						const fwdAttachments = [];
						if( msg.attachments && msg.attachments.length ) {
							for( const filename of msg.attachments ) {
								fwdAttachments.push( {
									filename: filename,
									messageId: msg.messageId
								} );
							}
						}
						Views.Compose( {
							subject: subject,
							content: fwdBody,
							attachments: fwdAttachments,
							inline: true
						} );
					}
				}
				break;
			}
			case 'add-attachment': {
				const picker = document.getElementById( 'file-picker' );
				picker.onchange = () => {
					for( const file of picker.files ) {
						const reader = new FileReader();
						reader.onload = ( ev ) => {
							attachmentsList.push( {
								name: file.name,
								size: file.size,
								bytes: new Uint8Array( ev.target.result ),
							} );
							RenderAttachmentLabels();
						};
						reader.readAsArrayBuffer( file );
					}
					picker.value = '';
				};
				picker.click();
				break;
			}
			case 'remove-attachment': {
				const idx = parseInt( target.getAttribute( 'data-att-index' ), 10 );
				if( !isNaN( idx ) && 0 <= idx && idx < attachmentsList.length ) {
					attachmentsList.splice( idx, 1 );
					RenderAttachmentLabels();
				}
				break;
			}
			case 'page-prev': {
				currentPage--;
				Views.Inbox( currentPage );
			} break;
			case 'page-next': {
				currentPage++;
				Views.Inbox( currentPage );
				break;
			}
			case 'cancel-compose': {
				attachmentsList = [];
				if( selectedMessageId ) {
					Views.Message( selectedMessageId );
				} else {
					ClosePane();
				}
				break;
			}
			case 'back': {
				selectedMessageId = null;
				ClosePane();
				if( !inboxData ) {
					Views.Inbox();
				}
				break;
			}
			case 'delete-message': {
				App.InlineConfirm( target, async () => {
					const msgId = target.getAttribute( 'data-id' );
					const data = await Api.Post( 'message_delete&messageId=' + encodeURIComponent( msgId ), {} );
					if( data && data.result ) {
						inboxData = null;
						selectedMessageId = null;
						ClosePane();
						Views.Inbox( currentPage );
					} else {
						App.ShowError( data && data.error ? data.error : 'Failed to delete message.' );
					}
				} );
				break;
			}
			case 'download': {
				const fn = target.getAttribute( 'data-fn' );
				const mid = target.getAttribute( 'data-mid' );
				const blob = await Api.Binary( 'attachment&messageId=' + encodeURIComponent( mid ) + '&filename=' + encodeURIComponent( fn ) );
				if( blob ) {
					const url = URL.createObjectURL( blob );
					const a = document.createElement( 'a' );
					a.href = url;
					a.download = fn;
					a.click();
					URL.revokeObjectURL( url );
				}
				break;
			}
			case 'delete-token': {
				App.InlineConfirm( target, async () => {
					const data = await Api.Post( 'token_delete&tokenId=' + encodeURIComponent( target.getAttribute( 'data-id' ) ), {} );
					if( data && data.result ) {
						Views.Tokens();
					} else {
						App.ShowError( data && data.error ? data.error : 'Failed to delete token.' );
					}
				} );
				break;
			}
			case 'create-token': {
				const name = document.getElementById( 'new-tok-name' ).value.trim();
				if( name ) {
					const noExpiry = document.getElementById( 'new-tok-noexpiry' );
					const dateInput = document.getElementById( 'new-tok-date' );
					const timeInput = document.getElementById( 'new-tok-time' );
					let expireAt = null;
					if( !noExpiry.checked && dateInput.value ) {
						expireAt = dateInput.value + ' ' + ( timeInput.value || '00:00' ) + ':00';
					}
					const data = await Api.Post( 'token_create', { name: name, expireAt: expireAt } );
					if( data ) {
						Views.Tokens( data );
					}
				}
				break;
			}
			case 'delete-user': {
				App.InlineConfirm( target, async () => {
					const data = await Api.Post( 'user_delete&address=' + encodeURIComponent( target.getAttribute( 'data-addr' ) ), {} );
					if( data && data.result ) {
						Views.Users();
					} else {
						App.ShowError( data && data.error ? data.error : 'Failed to delete user.' );
					}
				} );
				break;
			}
			case 'reset-password': {
				App.InlineConfirm( target, async () => {
					const newPassword = await Api.Post( 'password_reset&address=' + encodeURIComponent( target.getAttribute( 'data-addr' ) ), {} );
					if( newPassword ) {
						App.ShowPasswordDialog( newPassword );
					}
				} );
				break;
			}
		},
		InlineConfirm: ( btn, callback ) => {
			const id = btn.getAttribute( 'data-action' ) + '-' + ( btn.getAttribute( 'data-id' ) || btn.getAttribute( 'data-addr' ) || '' );
			if( btn.hasAttribute( 'data-confirmed' ) ) {
				clearTimeout( App.confirmTimers[ id ] );
				delete App.confirmTimers[ id ];
				btn.removeAttribute( 'data-confirmed' );
				callback();
			} else {
				const originalText = btn.textContent;
				btn.setAttribute( 'data-confirmed', '1' );
				btn.textContent = 'Sure?';
				App.confirmTimers[ id ] = setTimeout( () => {
					btn.removeAttribute( 'data-confirmed' );
					btn.textContent = originalText;
					delete App.confirmTimers[ id ];
				}, 3000 );
			}
		},
		SubmitCompose: async ( form ) => {
			const status = document.getElementById( 'cstatus' );
			status.style.display = 'block';
			status.style.color = 'var(--text)';
			status.textContent = 'Sending\u2026';

			const split = ( v ) => {
				return v ? v.split( ',' ).map( ( s ) => s.trim() ).filter( Boolean ) : [];
			};
			const to = split( form.to.value );
			const cc = split( form.cc.value );
			const bcc = split( form.bcc.value );
			const subject = form.subject.value || null;
			const content = form.content.value || null;
			const inReplyTo = document.getElementById( 'compose-in-reply-to' ).value || null;
			const threadId = document.getElementById( 'compose-thread-id' ).value || null;

			// Resolve forward attachments to binary
			const resolvedAttachments = [];
			for( const att of attachmentsList ) {
				if( !att.bytes ) {
					const blob = await Api.Binary(
						'attachment&messageId=' + encodeURIComponent( att.messageId )
						+ '&filename=' + encodeURIComponent( att.name )
					);
					if( blob ) {
						const buf = await blob.arrayBuffer();
						resolvedAttachments.push( {
							name: att.name,
							bytes: new Uint8Array( buf ),
							type: 'application/octet-stream'
						} );
					}
				} else {
					resolvedAttachments.push( att );
				}
			}
			resolvedAttachments.sort( ( a, b ) => a.name < b.name ? -1 : a.name > b.name ? 1 : 0 );

			const expireAt = new Date( Date.now() + 60000 ).toISOString().slice( 0, 19 ).replace( 'T', ' ' );
			const [ tokenResp, hashBuffers ] = await Promise.all( [
				Api.Post( 'token_create', { name: null, expireAt: expireAt } ),
				Promise.all( resolvedAttachments.map( ( a ) => crypto.subtle.digest( 'SHA-512', a.bytes ) ) )
			] );
			if( tokenResp ) {
				const tokenId = tokenResp.publicId;
				const tokenSecret = tokenResp.secret;
				const messageId = GenerateUUIDv6();
				const timestamp = Math.floor( Date.now() / 1000 );

				const sigAttachments = resolvedAttachments.map( ( a, iL1 ) => ( { hash: BytesToHex( hashBuffers[ iL1 ] ), name: a.name } ) );
				// Build metadata before signing (keys in alphabetical order for deterministic JSON)
				const metadata = {};
				if( inReplyTo ) {
					metadata.inReplyTo = inReplyTo;
				}
				if( threadId ) {
					metadata.thread = threadId;
				}

				const sigParts = [];
				if( bcc.length ) {
					sigParts.push( '"bcc":' + JSON.stringify( bcc ) );
				}
				if( cc.length ) {
					sigParts.push( '"cc":' + JSON.stringify( cc ) );
				}
				if( content ) {
					sigParts.push( '"content":' + JSON.stringify( content ) );
				}
				sigParts.push( '"from":' + JSON.stringify( USER_ADDRESS ) );
				sigParts.push( '"messageId":' + JSON.stringify( messageId ) );
				if( Object.keys( metadata ).length ) {
					sigParts.push( '"metadata":' + JSON.stringify( metadata ) );
				}
				if( subject ) {
					sigParts.push( '"subject":' + JSON.stringify( subject ) );
				}
				sigParts.push( '"to":' + JSON.stringify( to ) );
				sigParts.push( '"attachments":' + JSON.stringify( sigAttachments ) );
				const signingString = '{"message":{' + sigParts.join( ',' ) + '},"timestamp":' + timestamp + '}';
				const signature = await HmacSha512( tokenSecret, signingString );
				const auth = { hash: 'sha-512', id: tokenId, method: 'token', signature: signature, timestamp: timestamp };
				const dataObj = { authentication: auth, from: USER_ADDRESS, messageId: messageId, to: to };
				if( cc.length ) {
					dataObj.cc = cc;
				}
				if( bcc.length ) {
					dataObj.bcc = bcc;
				}
				if( Object.keys( metadata ).length ) {
					dataObj.metadata = metadata;
				}
				if( subject ) {
					dataObj.subject = subject;
				}
				if( content ) {
					dataObj.content = content;
				}

				const boundary = '----WMailBoundary' + BytesToHex( crypto.getRandomValues( new Uint8Array( 8 ) ) );
				const enc = new TextEncoder();
				const parts = [];
				parts.push( enc.encode( '--' + boundary + '\r\nContent-Type: application/json\r\n\r\n' + JSON.stringify( dataObj ) + '\r\n' ) );
				for( const a of resolvedAttachments ) {
					parts.push( enc.encode( '--' + boundary + '\r\nContent-Disposition: attachment; filename="' + a.name.replace( /\\/g, '\\\\' ).replace( /"/g, '\\"' ) + '"\r\nContent-Type: application/octet-stream\r\n\r\n' ) );
					parts.push( a.bytes );
					parts.push( enc.encode( '\r\n' ) );
				}
				parts.push( enc.encode( '--' + boundary + '--\r\n' ) );

				const wmtpUrl = location.protocol + '//' + SERVER_BASE + '/wmtp/';
				let sendOk = false;
				let sendError = '';
				try {
					const resp = await fetch( wmtpUrl + '?action=send', {
						method: 'POST',
						headers: { 'Content-Type': 'multipart/mixed; boundary=' + boundary },
						body: new Blob( parts )
					} );
					if( 200 == resp.status ) {
						const json = await resp.json();
						sendOk = json.result === true;
					} else {
						try {
							const json = await resp.json();
							sendError = json.error || 'Unknown error.';
						} catch( e ) {
							const statusMessages = { 400: 'Missing required fields, malformed body, or message has no subject, content, and no attachments.', 401: 'Invalid or expired authentication credentials.', 404: 'Sender address is not a known local user.', 413: 'Message exceeds the server size limit.' };
							sendError = statusMessages[ resp.status ] || ( 'Server returned ' + resp.status + '.' );
						}
					}
				} catch( e ) {
					sendError = 'Network error.';
				}

				await Api.Post( 'token_delete&tokenId=' + encodeURIComponent( tokenId ), {} );
				if( sendOk ) {
					if( DRAFT_AUTOSAVE ) { localStorage.removeItem( 'wm_compose' ); }
					attachmentsList = [];
					status.style.color = 'var(--success)';
					status.textContent = 'Message queued for delivery.';
					form.reset();
					setTimeout( () => {
						selectedMessageId = null;
						ClosePane();
						Views.Inbox();
					}, 2000 );
				} else {
					status.style.color = 'var(--danger)';
					status.textContent = sendError || 'Failed to send.';
				}
			} else {
				status.style.color = 'var(--danger)';
				status.textContent = 'Failed to create auth token.';
			}
		},

		CreateUser: async ( form ) => {
			const username = form.username.value.trim();
			const password = form.password.value;
			if( username && password ) {
				const isOwner = 'owner' == USER_ROLE;
				const role = ( isOwner && form.role ) ? form.role.value : 'user';
				const data = await Api.Post( 'user_create', { username: username, password: password, role: role } );
				if( data ) {
					Views.Users();
				}
			}
		},

		ShowPasswordDialog: ( password ) => {
			const overlay = document.createElement( 'div' );
			overlay.className = 'password-overlay';
			overlay.setAttribute( 'role', 'dialog' );
			overlay.setAttribute( 'aria-label', 'Password reset' );
			overlay.innerHTML = '<div style="background:var(--panel);border:1px solid var(--border);border-radius:4px;padding:1.5rem 2rem;max-width:400px">' +
				'<h2 style="margin:0 0 1rem;font-size:1rem">Password reset</h2>' +
				'<p style="color:var(--text-muted);font-size:.85rem;margin:0 0 .75rem">The new password is:</p>' +
				'<div class="mono" style="font-size:1.1rem;background:var(--bg);padding:.75rem 1rem;border-radius:4px;word-break:break-all;margin-bottom:1rem;user-select:all">' + esc( password ) + '</div>' +
				'<button class="pure-button pure-button-primary">Close</button>' +
				'</div>';
			document.body.appendChild( overlay );
			const closeBtn = overlay.querySelector( 'button' );
			closeBtn.focus();
			closeBtn.addEventListener( 'click', () => {
				document.body.removeChild( overlay );
			} );
		},
	};
	// #endregion

	App.Init();
})();
									</script>
				<?php break;
			case 'error': ?>
									<div class="pure-g"><div class="pure-u-1 pure-u-md-1-2 pure-u-lg-1-3" style="margin:3rem auto;padding:0 1rem">
										<h1>Error</h1>
										<p><?php echo htmlspecialchars( $data['body'] ); ?></p>
									</div></div>
			<?php } ?>
						</main>
					</div>
<?php if( 'install' !== $data['page'] ) { ?>
					<script>
( () => {
	let cronRunning = false;
	const cronTick = () => {
		if( !cronRunning ) {
			cronRunning = true;
			fetch( '<?php echo dirname( $_SERVER["SCRIPT_NAME"] ); ?>/?action=cron' ).catch( () => {} ).finally( () => {
				cronRunning = false;
			} );
		}
	};
	cronTick();
	setInterval( cronTick, 5 * 60 * 1000 );
} )();
					</script>
<?php } ?>
				</body>
				</html>
		<?php
	}
}
